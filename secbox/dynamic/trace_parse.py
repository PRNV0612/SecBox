"""Parse gVisor strace debug logs into a structured syscall trace.

gVisor's sentry records every guest syscall from *outside* the guest, so the
sample cannot see or suppress the trace (no ptrace, no TracerPid). Lines look
like:

    I1218 15:23:04.165883  1 strace.go:562] [   1:   1] sh E openat(AT_FDCWD, 0x.., O_RDONLY, 0o0)
    I1218 15:23:04.165910  1 strace.go:600] [   1:   1] sh X openat(..) = 3 (0x3) (8.3µs)

E = syscall entry, X = exit (carries the return value and an errno name on
failure). We key the event stream off X lines (one per completed call) and fall
back to E for calls that never returned (process killed mid-syscall).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# header up to and including the opening paren of the syscall
HEAD = re.compile(
    r"strace\.go:\d+\]\s+\[\s*(?P<pid>\d+):\s*(?P<tid>\d+)\]\s+(?P<comm>\S+)\s+"
    r"(?P<dir>[EX])\s+(?P<sys>\w+)\("
)
TS = re.compile(r"^[IWED](\d{4})\s(\d\d:\d\d:\d\d\.\d+)")
ERRNO_NUM = re.compile(r"errno=(\d+)")
# errno number -> name, for the common failures the grammar cares about
ERRNO_MAP = {1: "EPERM", 2: "ENOENT", 13: "EACCES", 21: "EISDIR", 38: "ENOSYS",
             110: "ETIMEDOUT", 111: "ECONNREFUSED", 101: "ENETUNREACH", 115: "EINPROGRESS"}


@dataclass
class Syscall:
    pid: int
    tid: int
    comm: str
    name: str
    args: str
    ret: str | None = None
    errno: str | None = None          # e.g. "EPERM", "ENOSYS" when the call failed
    duration_us: float | None = None
    ts: float | None = None


@dataclass
class Trace:
    syscalls: list[Syscall] = field(default_factory=list)
    comms: set[str] = field(default_factory=set)
    pids: set[int] = field(default_factory=set)
    truncated: bool = False

    @property
    def names(self) -> list[str]:
        return [s.name for s in self.syscalls]


_DUR = re.compile(r"\(([\d.]+)(ns|µs|us|ms|s)\)\s*$")
_UNIT = {"ns": 1e-3, "µs": 1.0, "us": 1.0, "ms": 1e3, "s": 1e6}


def _parse_ts(line: str) -> float | None:
    m = TS.match(line)
    if not m:
        return None
    hh, mm, rest = m.group(2).split(":")
    return int(hh) * 3600 + int(mm) * 60 + float(rest)


def _errno(reterr: str | None) -> str | None:
    if reterr and reterr[:1] == "E" and reterr[1:2].isupper():
        return reterr.split()[0]
    return None


def _split_call(rest: str) -> tuple[str, str]:
    """rest starts right after the syscall's '('. Return (args, result_tail).
    ' = ' (spaces around =) separates the call from its result; env/argv use
    bare '=' so they don't false-match."""
    idx = rest.rfind(") = ")
    if idx != -1:
        return rest[:idx], rest[idx + 4:]
    return rest.rstrip().removesuffix(")"), ""


def _tail_fields(tail: str):
    """Parse '0 (0x0) (3.4µs)' or '-1 errno=2 (no such file) (1.2µs)'."""
    ret = tail.split(None, 1)[0] if tail else None
    errno = None
    en = ERRNO_NUM.search(tail)
    if en:
        errno = ERRNO_MAP.get(int(en.group(1)), f"E{en.group(1)}")
    dur = None
    dm = _DUR.search(tail)
    if dm:
        dur = float(dm.group(1)) * _UNIT.get(dm.group(2), 1.0)
    return ret, errno, dur


def parse_text(text: str, max_events: int = 2_000_000) -> Trace:
    tr = Trace()
    pending_entries = []
    for line in text.splitlines():
        if "strace.go" not in line:
            continue
        m = HEAD.search(line)
        if not m:
            continue
        rest = line[m.end():]
        args, tail = _split_call(rest)
        if m.group("dir") == "E":
            pending_entries.append(m.group("sys"))
            continue
        ret, errno, dur = _tail_fields(tail)
        sc = Syscall(int(m.group("pid")), int(m.group("tid")), m.group("comm"),
                     m.group("sys"), args.strip(), ret=ret, errno=errno,
                     duration_us=dur, ts=_parse_ts(line))
        tr.syscalls.append(sc)
        tr.comms.add(sc.comm)
        tr.pids.add(sc.pid)
        if len(tr.syscalls) >= max_events:
            tr.truncated = True
            break
    # fall back to entry lines if nothing ever returned (killed mid-syscall)
    if not tr.syscalls and pending_entries:
        _parse_entries_only(text, tr)
    return tr


def _parse_entries_only(text: str, tr: Trace) -> None:
    for line in text.splitlines():
        if "strace.go" not in line:
            continue
        m = HEAD.search(line)
        if m and m.group("dir") == "E":
            args, _ = _split_call(line[m.end():])
            sc = Syscall(int(m.group("pid")), int(m.group("tid")), m.group("comm"),
                         m.group("sys"), args.strip(), ts=_parse_ts(line))
            tr.syscalls.append(sc)
            tr.comms.add(sc.comm)
            tr.pids.add(sc.pid)


def parse_dir_logs(boot_log_text: str) -> Trace:
    return parse_text(boot_log_text)
