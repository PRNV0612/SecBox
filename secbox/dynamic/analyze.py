"""Turn a parsed gVisor trace into (a) a behaviour report, (b) a dynamic feature
vector for the sequence/summary model, and (c) grammar-labelled behaviour tags.

The behaviour grammar is the heart of the pivot: instead of authoring malware,
we define documented, auditable rules over *syscall patterns*. Each rule turns a
measurable pattern (e.g. "many files read then rewritten to new high-entropy
names and the originals unlinked") into a behaviour tag with a severity. Benign
tools used in a malicious way (openssl encrypting a tree, cron edited to add a
job) therefore produce malicious-pattern tags, while the same tools used
normally do not. Tags are evidence; the ML model makes the final verdict.
"""
from __future__ import annotations

import math
import re
from collections import Counter

import numpy as np

from .trace_parse import Trace

# ---- syscall vocabulary (stable order => stable feature columns) ------------
VOCAB = [
    "read", "write", "openat", "openat2", "open", "close", "lseek", "pread64", "pwrite64",
    "stat", "fstat", "fstatat", "newfstatat", "lstat", "statx", "access", "faccessat",
    "mkdir", "mkdirat", "rmdir", "unlink", "unlinkat", "rename", "renameat", "renameat2",
    "chmod", "fchmod", "fchmodat", "chown", "fchownat", "truncate", "ftruncate", "link",
    "linkat", "symlink", "symlinkat", "readlink", "readlinkat", "getdents64", "getdents",
    "mmap", "mprotect", "munmap", "brk", "mremap", "madvise",
    "clone", "clone3", "fork", "vfork", "execve", "execveat", "exit", "exit_group", "wait4",
    "kill", "tgkill", "ptrace", "prctl", "seccomp", "setuid", "setgid", "setsid",
    "socket", "connect", "bind", "listen", "accept", "accept4", "sendto", "recvfrom",
    "sendmsg", "recvmsg", "send", "recv", "getsockopt", "setsockopt", "getpeername",
    "getsockname", "shutdown",
    "fcntl", "ioctl", "dup", "dup2", "dup3", "pipe", "pipe2", "eventfd2", "poll", "ppoll",
    "epoll_create1", "epoll_ctl", "epoll_wait", "select", "pselect6", "futex", "nanosleep",
    "clock_nanosleep", "clock_gettime", "gettimeofday", "time",
    "uname", "sysinfo", "getpid", "getppid", "getuid", "geteuid", "getgid", "getcwd",
    "sched_yield", "getrandom", "memfd_create", "mount", "umount2", "chroot", "pivot_root",
    "io_uring_setup", "io_uring_enter", "io_uring_register", "bpf", "perf_event_open",
    "userfaultfd", "keyctl", "add_key", "init_module", "finit_module", "setrlimit",
    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack", "arch_prctl",
    "set_tid_address", "set_robust_list", "rseq", "capget", "capset", "personality",
    "process_vm_readv", "process_vm_writev",
]
IDX = {s: i for i, s in enumerate(VOCAB)}
NV = len(VOCAB)

# gVisor renders a pathname argument as "0x<addr> <path>", where <path> may be
# absolute (/etc/x), relative (./x) or a bare name (x). Capture that trailing
# token. The dirfd "AT_FDCWD /cwd" is deliberately NOT captured as a file.
PTR = re.compile(r"0x[0-9a-f]+\s+([^\s,()\[\]]+)")
ARGV = re.compile(r"\[(.*?)\]")
IPPORT = re.compile(r"Addr:\s*([0-9a-fA-F.:]+),\s*Port:\s*(\d+)")
MINING_PORTS = {3333, 4444, 5555, 7777, 8333, 9999, 14433, 14444, 45560, 3032, 5730}
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC")

# /etc/passwd is deliberately excluded: world-readable, read by id/ls/getpwnam etc.
SENSITIVE_READS = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "id_rsa", "id_ed25519",
                   "id_ecdsa", "authorized_keys", ".aws/credentials", ".docker/config.json",
                   ".kube/config", ".gnupg/")
PERSIST_PATHS = ("/etc/cron", "/var/spool/cron", "crontab", "/etc/rc.local", "/etc/init.d",
                 "/etc/systemd/system", "/lib/systemd/system", ".bashrc", ".bash_profile",
                 ".profile", "/etc/profile.d", "authorized_keys", "/etc/ld.so.preload")
PROBE_PATHS = ("/.dockerenv", "/run/.containerenv", "/proc/1/cgroup", "/proc/self/cgroup",
               "/proc/self/status", "/sys/class/dmi", "/sys/hypervisor", "/proc/cpuinfo",
               "/proc/meminfo", "/proc/self/mounts", "/proc/modules", "/proc/scsi")
SANDBOX_STRINGS = ("docker", "kubepods", "vbox", "vmware", "qemu", "hypervisor", "gvisor")


def _paths(sc) -> list[str]:
    return PTR.findall(sc.args)


def _first_path(sc) -> str | None:
    # for *at syscalls with AT_FDCWD the first pointer token is the pathname
    m = PTR.search(sc.args)
    return m.group(1) if m else None


def analyze(trace: Trace, duration_s: float | None = None) -> tuple[dict, np.ndarray, list[dict]]:
    names = trace.names
    n = len(names)
    hist = Counter(names)

    # file activity
    files_opened, files_written, files_created, files_unlinked, files_renamed = set(), set(), set(), set(), set()
    dirs_listed = 0
    high_write_bytes = 0
    for sc in trace.syscalls:
        if sc.name in ("openat", "openat2", "open"):
            p = _first_path(sc)
            if p:
                files_opened.add(p)
                if any(f in sc.args for f in WRITE_FLAGS):
                    files_written.add(p)
                if "O_CREAT" in sc.args and sc.name != "open":
                    files_created.add(p)
        elif sc.name in ("unlink", "unlinkat"):
            p = _first_path(sc)
            if p:
                files_unlinked.add(p)
        elif sc.name in ("rename", "renameat", "renameat2"):
            ps = _paths(sc)
            if ps:
                files_renamed.add(ps[0])
        elif sc.name in ("getdents64", "getdents"):
            dirs_listed += 1
        elif sc.name in ("write", "pwrite64") and sc.ret and sc.ret.lstrip("-").isdigit():
            high_write_bytes += max(0, int(sc.ret))

    # network
    net_syscalls = sum(hist[s] for s in ("socket", "connect", "sendto", "recvfrom",
                                         "sendmsg", "recvmsg", "send", "recv", "bind"))
    connects = [sc for sc in trace.syscalls if sc.name == "connect"]
    dests, dest_ports = [], set()
    for sc in connects:
        m = IPPORT.search(sc.args)
        if m:
            dests.append(f"{m.group(1)}:{m.group(2)}")
            dest_ports.add(int(m.group(2)))
    # non-DNS contacts (port 53 is just name resolution via the resolver)
    nondns = [d for d in dests if not d.endswith(":53")]

    # process
    execs = [sc for sc in trace.syscalls if sc.name in ("execve", "execveat")]
    exec_targets = []
    for sc in execs:
        p = _first_path(sc)
        if p:
            exec_targets.append(p)
    forks = sum(hist[s] for s in ("clone", "clone3", "fork", "vfork"))

    # evasion / recon reads
    all_paths = [p for sc in trace.syscalls for p in _paths(sc)]
    probe_hits = sorted({p for p in all_paths if any(pp in p for pp in PROBE_PATHS)})
    sensitive_hits = sorted({p for p in all_paths if any(s in p for s in SENSITIVE_READS)})
    persist_hits = sorted({p for p in files_written | files_created
                           if any(pp in p for pp in PERSIST_PATHS)})
    uname_calls = hist["uname"] + hist["sysinfo"]
    sleeps = hist["nanosleep"] + hist["clock_nanosleep"]
    timing = hist["clock_gettime"] + hist["gettimeofday"] + hist["time"]

    behaviours = _grammar(
        n=n, hist=hist, files_written=files_written, files_unlinked=files_unlinked,
        files_renamed=files_renamed, files_created=files_created, dirs_listed=dirs_listed,
        connects=connects, dests=dests, nondns=nondns, dest_ports=dest_ports, forks=forks,
        exec_targets=exec_targets, probe_hits=probe_hits, sensitive_hits=sensitive_hits,
        persist_hits=persist_hits, uname_calls=uname_calls, sleeps=sleeps, timing=timing,
        duration_s=duration_s,
    )

    report = {
        "syscalls_total": n, "distinct_syscalls": len(hist), "processes": len(trace.pids),
        "truncated": trace.truncated,
        "top_syscalls": hist.most_common(15),
        "files": {"opened": len(files_opened), "written": len(files_written),
                  "created": len(files_created), "unlinked": len(files_unlinked),
                  "renamed": len(files_renamed), "dir_listings": dirs_listed,
                  "bytes_written": high_write_bytes},
        "network": {"socket_calls": net_syscalls, "connects": len(connects),
                    "destinations": sorted(set(dests))[:30]},
        "process": {"execs": len(execs), "exec_targets": exec_targets[:30], "forks": forks},
        "evasion": {"sandbox_probe_paths": probe_hits, "uname_sysinfo_calls": uname_calls,
                    "sleep_calls": sleeps, "timing_calls": timing},
        "sensitive_reads": sensitive_hits, "persistence_writes": persist_hits,
        "behaviours": behaviours,
    }
    vec = _vectorize(trace, hist, report, duration_s)
    return report, vec, behaviours


def _grammar(**f) -> list[dict]:
    """Documented behaviour rules. Each returns a tag with severity + evidence."""
    out = []
    def tag(name, sev, attack, why):
        out.append({"behaviour": name, "severity": sev, "attack": attack, "evidence": why})

    n = max(1, f["n"])
    # bulk file transformation: many files rewritten+removed/renamed -> ransomware pattern
    rewrites = len(f["files_written"]); removed = len(f["files_unlinked"]); renamed = len(f["files_renamed"])
    if rewrites >= 20 and (removed + renamed) >= 15 and f["dirs_listed"] >= 1:
        tag("mass_file_transformation", "high", "T1486",
            f"{rewrites} files written, {removed} unlinked, {renamed} renamed after {f['dirs_listed']} dir scans")
    elif renamed >= 15 and f["dirs_listed"] >= 1:
        tag("mass_file_renaming", "high", "T1486", f"{renamed} files renamed after directory enumeration")
    elif removed >= 25 and f["dirs_listed"] >= 1:
        tag("mass_file_deletion", "high", "T1485", f"{removed} files deleted after directory enumeration")
    # mining pool contact (stratum ports) -> cryptomining
    mining = sorted(p for p in f["dest_ports"] if p in MINING_PORTS)
    if mining:
        tag("mining_pool_contact", "high", "T1496", f"connects to mining port(s) {mining}")
    # network beaconing. HTTP connects are sometimes hidden by the resolver layer,
    # but repeated C2-name resolution (DNS) is a reliable beacon signal.
    nondns = f["nondns"]
    dns_count = sum(1 for d in f["dests"] if d.endswith(":53"))
    contacts = max(dns_count, len(nondns))
    if contacts >= 3 and f["sleeps"] >= 2:
        tag("periodic_network_beacon", "high", "T1071",
            f"{contacts} network contacts interleaved with {f['sleeps']} sleeps (jitter pattern)")
    elif dns_count >= 8:
        tag("excessive_dns_lookups", "medium", "T1568.002", f"{dns_count} name lookups (DGA-like)")
    elif len(nondns) >= 1 or dns_count >= 1:
        # a single network contact is common in benign software (update checks etc.)
        tag("network_contact", "low", "T1071",
            f"contacts {sorted(set(nondns))[:5] or 'resolved host(s)'}")
    # persistence
    if f["persist_hits"]:
        tag("persistence_mechanism", "high", "T1053/T1543/T1098", f"writes {f['persist_hits'][:5]}")
    # credential access
    if f["sensitive_hits"]:
        tag("credential_file_access", "high", "T1552", f"reads {f['sensitive_hits'][:5]}")
    # sandbox / VM probing
    if len(f["probe_hits"]) >= 3 or (f["probe_hits"] and f["uname_calls"]):
        tag("environment_profiling", "medium", "T1497",
            f"probes {f['probe_hits'][:5]} + {f['uname_calls']} uname/sysinfo")
    # process spawning / shelling out (thresholds set so a single bash -c wrapper
    # or an ordinary multi-command pipeline does NOT trip these)
    shells = [t for t in f["exec_targets"] if t.endswith(("/sh", "/bash", "/dash", "/busybox"))]
    if f["forks"] >= 15 and len(f["exec_targets"]) >= 8:
        tag("heavy_process_spawning", "low", "T1059", f"{f['forks']} forks, {len(f['exec_targets'])} execs")
    if len(shells) >= 3:
        tag("repeated_shell_execution", "low", "T1059.004", f"{len(shells)} shell execs")
    # download-and-execute: network contact + a freshly created file made executable + run
    created_execs = [t for t in f["exec_targets"] if any(d in t for d in ("/tmp", "/scratch", "/dev/shm", "stage"))]
    net_any = bool(f["nondns"]) or any(d.endswith(":53") for d in f["dests"])
    if net_any and (f["hist"].get("chmod", 0) or f["hist"].get("fchmodat", 0) or f["hist"].get("fchmod", 0)) and created_execs:
        tag("download_and_execute", "high", "T1105", f"fetch + chmod + exec {created_execs[:3]}")
    # fileless: memfd_create + exec
    if f["hist"].get("memfd_create", 0) and any("/proc/self/fd" in t or "memfd" in t for t in f["exec_targets"]):
        tag("fileless_execution", "high", "T1620", "memfd_create followed by exec from memory fd")
    # syscall-monitor evasion primitives
    if f["hist"].get("io_uring_setup", 0) or f["hist"].get("io_uring_enter", 0):
        tag("io_uring_activity", "medium", "T1562.001", "uses io_uring (syscall-monitor bypass)")
    if f["hist"].get("ptrace", 0):
        tag("ptrace_use", "low", "T1622", f"{f['hist']['ptrace']} ptrace calls (anti-debug/injection)")
    # CPU-bound with little I/O -> miner-like
    compute = f["hist"].get("futex", 0) + f["hist"].get("sched_yield", 0)
    if f["duration_s"] and f["duration_s"] > 5 and n > 500 and rewrites < 3 and compute > n * 0.3:
        tag("cpu_intensive_low_io", "medium", "T1496", "sustained compute with minimal file I/O")
    if not out:
        tag("benign_activity", "none", "-", "no malicious pattern matched")
    return out


def _vectorize(trace: Trace, hist: Counter, report: dict, duration_s: float | None) -> np.ndarray:
    n = max(1, len(trace.syscalls))
    # block 1: normalised syscall histogram over the fixed vocabulary
    h = np.zeros(NV, dtype=np.float32)
    other = 0
    for s, c in hist.items():
        if s in IDX:
            h[IDX[s]] = c
        else:
            other += c
    h /= n
    # block 2: normalised bigrams over vocabulary (hashed to 256)
    from sklearn.feature_extraction import FeatureHasher
    seq = [s for s in trace.names if s in IDX]
    bigrams = [f"{a}>{b}" for a, b in zip(seq, seq[1:])]
    bg = FeatureHasher(256, input_type="string").transform([bigrams]).toarray()[0]
    bsum = np.abs(bg).sum() or 1.0
    bg = bg / bsum
    # block 3: summary scalars (log-scaled counts + rates)
    fi = report["files"]; nw = report["network"]; pr = report["process"]; ev = report["evasion"]
    scal = np.array([
        math.log1p(n), report["distinct_syscalls"] / NV, report["processes"],
        math.log1p(fi["opened"]), math.log1p(fi["written"]), math.log1p(fi["created"]),
        math.log1p(fi["unlinked"]), math.log1p(fi["renamed"]), math.log1p(fi["dir_listings"]),
        math.log1p(fi["bytes_written"]), math.log1p(nw["socket_calls"]), math.log1p(nw["connects"]),
        len(nw["destinations"]), math.log1p(pr["execs"]), math.log1p(pr["forks"]),
        len(ev["sandbox_probe_paths"]), math.log1p(ev["uname_sysinfo_calls"]),
        math.log1p(ev["sleep_calls"]), math.log1p(ev["timing_calls"]),
        len(report["sensitive_reads"]), len(report["persistence_writes"]),
        other / n, (duration_s or 0.0),
    ], dtype=np.float32)
    return np.hstack([h, bg, scal])


DIM = NV + 256 + 23


def feature_names() -> list[str]:
    return ([f"sys:{s}" for s in VOCAB] + [f"bigram_h{i}" for i in range(256)] +
            ["log_total", "distinct_ratio", "procs", "log_opened", "log_written", "log_created",
             "log_unlinked", "log_renamed", "log_dirlist", "log_bytes_written", "log_sock",
             "log_connect", "n_dests", "log_execs", "log_forks", "n_probe", "log_uname",
             "log_sleep", "log_timing", "n_sensitive", "n_persist", "other_ratio", "duration_s"])
