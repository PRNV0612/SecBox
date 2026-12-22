"""Detonation orchestration.

Runs ON the Mac host, drives secbox-vm over `podman machine ssh`. A sample (or a
benign behaviour scenario) is executed inside a gVisor container whose syscalls
are recorded by gVisor's sentry. Nothing from the Mac is ever mounted into the
container: the sample is streamed into the VM's own disk first.

    from secbox.dynamic.runner import Sandbox
    sb = Sandbox()
    res = sb.run_command(["sh", "-c", "cat /etc/hostname"])          # scenario
    res = sb.run_sample("/path/to/elf", argv=["--help"])             # real sample
"""
from __future__ import annotations

import hashlib
import json
import shlex
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .analyze import analyze
from .trace_parse import parse_text

RUNNER_IMAGE = "localhost/secbox-runner:latest"
VM_ROOT = "/var/lib/secbox"


@dataclass
class RunResult:
    run_id: str
    exit_code: int
    timed_out: bool
    wall_s: float
    report: dict
    behaviours: list
    vector: list = field(default_factory=list)
    syscall_seq: list = field(default_factory=list)  # ordered syscall names (capped)
    stdout: str = ""


class Sandbox:
    def __init__(self, vm: str = "secbox-vm", runtime: str = "runsc",
                 image: str = RUNNER_IMAGE, memory: str = "512m",
                 nproc: int = 96, pids: int = 256):
        self.vm, self.runtime, self.image = vm, runtime, image
        self.memory, self.nproc, self.pids = memory, nproc, pids
        self._ensure_up()

    # -- low-level VM helpers -------------------------------------------------
    def _ssh(self, script: str, stdin: bytes | None = None, timeout: int | None = None):
        # Pass the script as ONE argument: `podman machine ssh` space-joins argv
        # without re-quoting, so a split `bash -c "<script>"` would collapse and
        # break. As a single arg the remote login shell interprets &&, |, etc.,
        # and any stdin bytes are forwarded to the remote command (tar -xf -,
        # install /dev/stdin ...).
        return subprocess.run(
            ["podman", "machine", "ssh", self.vm, "--", script],
            input=stdin, capture_output=True, timeout=timeout)

    def _ensure_up(self):
        r = subprocess.run(["podman", "machine", "list", "--format", "{{.Name}} {{.Running}}"],
                           capture_output=True, text=True)
        if f"{self.vm} true" not in r.stdout:
            raise RuntimeError(f"{self.vm} is not running. Start it: podman machine start {self.vm}")

    # -- image build ----------------------------------------------------------
    def build_image(self, context: Path) -> None:
        context = Path(context)
        tar = subprocess.run(["tar", "-C", str(context), "-cf", "-", "."], capture_output=True)
        self._ssh(f"sudo rm -rf {VM_ROOT}/ctx && sudo mkdir -p {VM_ROOT}/ctx && "
                  f"sudo tar -C {VM_ROOT}/ctx -xf -", stdin=tar.stdout)
        out = self._ssh(f"sudo podman build -t secbox-runner:latest {VM_ROOT}/ctx 2>&1 | tail -4")
        print(out.stdout.decode()[-800:])
        self.ensure_docs_template()

    def ensure_docs_template(self) -> None:
        """Extract the baked-in decoys once to a VM-side template dir. Each run
        gets a fresh writable copy of this, bind-mounted in — so the copy never
        appears in the sample's own syscall trace."""
        self._ssh(
            f"test -d {VM_ROOT}/docs-template || "
            f"(cid=$(sudo podman create {self.image}) && sudo mkdir -p {VM_ROOT}/docs-template && "
            f"sudo podman cp $cid:/home/deploy/Documents/. {VM_ROOT}/docs-template/ && "
            f"sudo podman rm $cid)")

    # -- core run -------------------------------------------------------------
    def _run(self, run_cmd_json: str, timeout_s: int, network: str,
             sample_host_path: str | None, sample_argv: list[str] | None,
             stage_docs: bool = False) -> RunResult:
        rid = uuid.uuid4().hex[:16]
        rundir = f"{VM_ROOT}/runs/{rid}"
        mount, target = "", ""
        docs_mount = ""
        if stage_docs:
            docs_mount = (f"-v {rundir}/docs:/home/deploy/Documents:rw")
        if sample_host_path:
            data = Path(sample_host_path).read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            self._ssh(f"sudo mkdir -p {VM_ROOT}/samples && sudo install -m 0555 /dev/stdin "
                      f"{VM_ROOT}/samples/{sha}", stdin=data)
            mount = f"-v {VM_ROOT}/samples/{sha}:/sample/bin:ro"
            target = "/sample/bin " + " ".join(shlex.quote(a) for a in (sample_argv or []))

        if network == "none":
            net = "--network=none"
        elif network == "sinkhole":
            net = "--network=secbox-sink --dns=10.188.0.2"  # all names -> sinkhole
        else:
            net = f"--network={network}"
        cmd = json.loads(run_cmd_json)
        inner = (target if sample_host_path else " ".join(shlex.quote(c) for c in cmd))
        stage = (f"sudo mkdir -p {rundir}/docs && "
                 f"sudo cp -a {VM_ROOT}/docs-template/. {rundir}/docs/ 2>/dev/null; "
                 # the sample runs as the unprivileged 'deploy' user; let it own
                 # the throwaway decoys so file-write/unlink behaviour is possible
                 f"sudo chmod -R 0777 {rundir}/docs; "
                 ) if stage_docs else ""
        script = f"""
set -o pipefail
sudo mkdir -p {rundir}
{stage}
start=$(date +%s.%N)
sudo timeout --signal=KILL {timeout_s} podman run --rm \
  --runtime=/usr/local/bin/{self.runtime} \
  --runtime-flag=overlay2=root:self \
  --runtime-flag=debug --runtime-flag=strace \
  --runtime-flag=debug-log={rundir}/ \
  --security-opt label=disable --security-opt no-new-privileges \
  --cap-drop=ALL {net} --read-only --tmpfs /tmp:size=64m \
  --tmpfs /home/deploy/scratch:size=128m \
  --memory {self.memory} --ulimit nproc={self.nproc}:{self.nproc} --pids-limit {self.pids} \
  --hostname web-prod-03 {docs_mount} {mount} {self.image} {inner}
rc=$?
end=$(date +%s.%N)
echo "SECBOX_RC=$rc"
echo "SECBOX_WALL=$(echo "$end - $start" | bc)"
sudo cat {rundir}/*boot.txt 2>/dev/null
sudo rm -rf {rundir}
"""
        t0 = time.time()
        try:
            out = self._ssh(script, timeout=timeout_s + 60)
            raw = out.stdout.decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            self._ssh(f"sudo rm -rf {rundir}")
            raise
        wall = time.time() - t0
        rc, timed_out, boot = self._split_output(raw)
        trace = parse_text(boot)
        report, vec, beh = analyze(trace, duration_s=wall)
        report["run"] = {"id": rid, "exit_code": rc, "timed_out": timed_out,
                         "wall_s": round(wall, 2), "network": network}
        return RunResult(rid, rc, timed_out, wall, report, beh, vec.tolist(),
                         syscall_seq=trace.names[:8192], stdout=raw[:2000])

    @staticmethod
    def _split_output(raw: str):
        rc, timed_out = -1, False
        lines = raw.splitlines()
        boot_start = 0
        for i, ln in enumerate(lines):
            if ln.startswith("SECBOX_RC="):
                rc = int(ln.split("=", 1)[1] or -1)
                timed_out = rc == 137  # SIGKILL from timeout
            if "strace.go" in ln and not boot_start:
                boot_start = i
        boot = "\n".join(lines[boot_start:]) if boot_start else ""
        return rc, timed_out, boot

    def run_command(self, cmd: list[str], timeout_s: int = 40, network: str = "none",
                    stage_docs: bool = False) -> RunResult:
        return self._run(json.dumps(cmd), timeout_s, network, None, None, stage_docs)

    def run_sample(self, path: str, argv: list[str] | None = None,
                   timeout_s: int = 40, network: str = "none",
                   stage_docs: bool = False) -> RunResult:
        return self._run("[]", timeout_s, network, path, argv or [], stage_docs)
