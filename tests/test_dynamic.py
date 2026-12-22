"""Unit tests for the dynamic trace parser and behaviour grammar.

These run against recorded gVisor logs / synthetic traces and need no VM, so CI
can run them anywhere.
"""
import os

import numpy as np
import pytest

from secbox.dynamic import analyze as an
from secbox.dynamic import trace_parse as tp
from secbox.dynamic.trace_parse import Syscall, Trace

ROOT = os.path.dirname(os.path.dirname(__file__))
FIX = os.path.join(ROOT, "tests", "fixtures")


def test_parse_real_log():
    tr = tp.parse_text(open(os.path.join(FIX, "sample_boot.log")).read())
    assert len(tr.syscalls) > 100
    assert {"sh", "cat", "id"} <= tr.comms
    assert any(s.name == "execve" and s.ret == "0" for s in tr.syscalls)
    assert any(s.name == "fstatat" and s.errno == "ENOENT" for s in tr.syscalls)


def test_parse_handles_errno_and_paths():
    tr = tp.parse_text(open(os.path.join(FIX, "sample_boot.log")).read())
    opens = [s for s in tr.syscalls if s.name == "openat"]
    assert opens and any("/tmp/x" in s.args for s in opens)


def _mk(names_args):
    """Build a Trace from (name, args, [ret], [errno]) tuples."""
    scs = []
    for i, t in enumerate(names_args):
        name, args = t[0], t[1]
        scs.append(Syscall(1, 1, "x", name, args, ret=t[2] if len(t) > 2 else "0",
                           errno=t[3] if len(t) > 3 else None))
    tr = Trace(scs, {"x"}, {1})
    return tr


def test_relative_paths_extracted():
    tr = _mk([("openat", "AT_FDCWD /home/deploy/Documents, 0xabc ./a.txt.locked, O_WRONLY|O_CREAT, 0o666")])
    rep, _, _ = an.analyze(tr)
    assert rep["files"]["written"] == 1 and rep["files"]["created"] == 1


def test_grammar_ransomware():
    calls = [("getdents64", "0x3 /docs")]
    for i in range(30):
        calls.append(("openat", f"AT_FDCWD /d, 0xabc ./f{i}.locked, O_WRONLY|O_CREAT|O_TRUNC, 0o666"))
        calls.append(("unlinkat", f"AT_FDCWD /d, 0xabc ./f{i}, 0x0"))
    rep, vec, beh = an.analyze(_mk(calls))
    names = {b["behaviour"] for b in beh}
    assert "mass_file_transformation" in names
    assert vec.shape == (an.DIM,) and np.isfinite(vec).all()


def test_grammar_mass_rename():
    calls = [("getdents64", "0x3 /docs")]
    for i in range(20):
        calls.append(("renameat", f"AT_FDCWD /d, 0xabc ./f{i}, 0xff, 0xdef ./f{i}.CRYPTED"))
    beh = an.analyze(_mk(calls))[2]
    assert "mass_file_renaming" in {b["behaviour"] for b in beh}


def test_grammar_beacon():
    calls = []
    for _ in range(5):
        calls.append(("connect", "0x4 socket, 0xabc {Family: AF_INET, Addr: 10.0.0.9, Port: 53}, 0x10"))
        calls.append(("nanosleep", "0xabc {Sec: 1}"))
    beh = an.analyze(_mk(calls))[2]
    assert "periodic_network_beacon" in {b["behaviour"] for b in beh}


def test_grammar_mining_port():
    beh = an.analyze(_mk([("connect", "0x4 s, 0xa {Family: AF_INET, Addr: 1.2.3.4, Port: 3333}, 0x10")]))[2]
    assert "mining_pool_contact" in {b["behaviour"] for b in beh}


def test_grammar_persistence_and_probe():
    calls = [("openat", "AT_FDCWD /, 0xa /home/deploy/.bashrc, O_WRONLY|O_APPEND|O_CREAT, 0o644"),
             ("openat", "AT_FDCWD /, 0xa /proc/1/cgroup, O_RDONLY, 0o0"),
             ("openat", "AT_FDCWD /, 0xa /.dockerenv, O_RDONLY, 0o0"),
             ("openat", "AT_FDCWD /, 0xa /sys/class/dmi/id/product_name, O_RDONLY, 0o0"),
             ("uname", "0xabc")]
    beh = {b["behaviour"] for b in an.analyze(_mk(calls))[2]}
    assert "persistence_mechanism" in beh and "environment_profiling" in beh


def test_grammar_credentials_excludes_passwd():
    # reading /etc/passwd is benign (id, ls -l); /etc/shadow is not
    benign = an.analyze(_mk([("openat", "AT_FDCWD /, 0xa /etc/passwd, O_RDONLY, 0o0")]))[2]
    assert "credential_file_access" not in {b["behaviour"] for b in benign}
    mal = an.analyze(_mk([("openat", "AT_FDCWD /, 0xa /etc/shadow, O_RDONLY, 0o0")]))[2]
    assert "credential_file_access" in {b["behaviour"] for b in mal}


def test_benign_trace_is_benign():
    tr = tp.parse_text(open(os.path.join(FIX, "sample_boot.log")).read())
    beh = an.analyze(tr, 0.3)[2]
    assert {b["behaviour"] for b in beh} == {"benign_activity"}


def test_feature_dim_stable():
    assert an.DIM == an.NV + 256 + 23 == len(an.feature_names())
