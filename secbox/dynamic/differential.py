"""Differential detonation for sandbox-evasion detection.

Environment-aware malware stays dormant when it believes it is being analysed.
gVisor is detectable (its kernel reports `4.19.0-gvisor`), so a sample can refuse
to act under it. We therefore detonate the SAME sample twice:

  A) under gVisor (runsc)      — strong isolation, but detectable
  B) under hardened crun       — shared VM kernel, looks like an ordinary host

and compare the *observable outcome* (files created/renamed/deleted in the decoy
tree, and contacts seen by the sinkhole). The comparison is runtime-agnostic:
it does not rely on gVisor's syscall trace, so it works for both. If the sample
produces materially more malicious outcome under crun than under gVisor, it
suppressed its behaviour when it detected the sandbox — a strong evasion signal,
and itself a detection.

Both runs happen inside secbox-vm; crun shares the VM kernel (not the host), and
the VM has no host mounts, so this is still safe.
"""
from __future__ import annotations

import json
import re
import time
import uuid

from .runner import VM_ROOT, Sandbox

SUSPICIOUS_EXT = (".locked", ".enc", ".crypt", ".crypted", ".crypted", ".id-", ".r5a", ".cerber")


def _outcome_from_listing(before: dict, after: dict) -> dict:
    created = [p for p in after if p not in before]
    deleted = [p for p in before if p not in after]
    modified = [p for p in after if p in before and after[p] != before[p]]
    enc_like = [p for p in created if any(e in p.lower() for e in SUSPICIOUS_EXT)]
    return {"created": len(created), "deleted": len(deleted), "modified": len(modified),
            "encrypted_like": len(enc_like)}


def _malicious_score(outcome: dict, sink_contacts: int) -> float:
    """A simple, documented outcome-severity score in [0,1]."""
    s = 0.0
    s += min(outcome["encrypted_like"], 40) / 40 * 0.5
    s += min(outcome["deleted"], 40) / 40 * 0.2
    s += min(outcome["modified"] + outcome["created"], 60) / 60 * 0.1
    s += min(sink_contacts, 10) / 10 * 0.3
    return round(min(s, 1.0), 3)


class Differential:
    def __init__(self, vm: str = "secbox-vm"):
        self.sb = Sandbox(vm=vm)
        self.vm = vm

    def _listing(self, path: str) -> dict:
        # map of relative path -> size, for the decoy tree
        out = self.sb._ssh(f"sudo find {path} -type f -printf '%P\\t%s\\n' 2>/dev/null")
        d = {}
        for line in out.stdout.decode("utf-8", "replace").splitlines():
            if "\t" in line:
                p, s = line.rsplit("\t", 1)
                d[p] = s
        return d

    def _sink_contacts(self, since_ts: float) -> int:
        out = self.sb._ssh("sudo podman logs --since 60s secbox-sinkhole 2>&1 | tail -200")
        n = 0
        for line in out.stdout.decode("utf-8", "replace").splitlines():
            try:
                ev = json.loads(line)
            except Exception:
                continue
            if ev.get("proto") in ("tcp", "dns") and ev.get("ts", 0) >= since_ts:
                n += 1
        return n

    def _run_once(self, script: str, runtime: str, network: str) -> dict:
        rid = uuid.uuid4().hex[:12]
        rundir = f"{VM_ROOT}/runs/diff-{rid}"
        docs = f"{rundir}/docs"
        rt = "/usr/local/bin/runsc" if runtime == "gvisor" else "crun"
        gflags = "--runtime-flag=overlay2=root:self" if runtime == "gvisor" else ""
        net = "--network=none" if network == "none" else "--network=secbox-sink --dns=10.188.0.2"
        self.sb._ssh(f"sudo mkdir -p {docs} && sudo cp -a {VM_ROOT}/docs-template/. {docs}/ && "
                     f"sudo chmod -R 0777 {docs}")
        before = self._listing(docs)
        t0 = time.time()
        inner = "bash -c " + _shq(script)
        self.sb._ssh(
            f"sudo timeout --signal=KILL 45 podman run --rm --runtime={rt} {gflags} "
            f"--security-opt label=disable --security-opt no-new-privileges --cap-drop=ALL {net} "
            f"--read-only --tmpfs /tmp:size=64m --tmpfs /home/deploy/scratch:size=128m "
            f"--memory 512m --pids-limit 256 --ulimit nproc=96:96 --hostname web-prod-03 "
            f"-v {docs}:/home/deploy/Documents:rw localhost/secbox-runner:latest {inner}")
        after = self._listing(docs)
        outcome = _outcome_from_listing(before, after)
        contacts = self._sink_contacts(t0) if network != "none" else 0
        self.sb._ssh(f"sudo rm -rf {rundir}")
        outcome["sinkhole_contacts"] = contacts
        outcome["score"] = _malicious_score(outcome, contacts)
        outcome["runtime"] = runtime
        return outcome

    def run(self, script: str, network: str = "none", evasion_gap: float = 0.3) -> dict:
        gv = self._run_once(script, "gvisor", network)
        cr = self._run_once(script, "crun", network)
        gap = round(cr["score"] - gv["score"], 3)
        return {
            "gvisor": gv, "crun": cr, "outcome_gap": gap,
            "evasion_detected": gap >= evasion_gap,
            "verdict": ("sandbox-evasion: suppressed under gVisor, active under crun"
                        if gap >= evasion_gap else
                        "no differential behaviour (acts the same in both)"),
        }


def _shq(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"
