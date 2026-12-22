"""SecBox ELF feature vector (EMBER-style, ~1.8K dims).

Blocks (in order):
  byte_histogram 256 | byte_entropy 256 | strings 100 | linux_iocs 12 |
  general 15 | header 40 | section 205 | segments 16 | imports 640 |
  toolchain 24 | opcodes 272
"""
from __future__ import annotations

import re

import lief
import numpy as np
from sklearn.feature_extraction import FeatureHasher

from . import common, opcodes

lief.logging.disable()

IOC_RX = {
    "urls": rb"https?://",
    "ipv4": rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])",
    "procfs": rb"/proc/",
    "persistence": rb"/etc/cron|crontab|/etc/rc\.local|/etc/init\.d|systemd/system|\.bashrc|\.profile|authorized_keys",
    "tmp_dirs": rb"/tmp/|/dev/shm|/var/tmp|/var/run",
    "downloader": rb"wget |curl |tftp |ftpget|busybox",
    "chmod": rb"chmod \+x|chmod 7[0-7]{2}",
    "miner": rb"stratum\+(?:tcp|ssl)|xmrig|cryptonight|randomx|monero",
    "sandbox_probe": rb"\.dockerenv|\.containerenv|/proc/1/cgroup|kubepods|hypervisor|VBOX|VMware|QEMU|TracerPid|/sys/class/dmi",
    "preload": rb"LD_PRELOAD|ld\.so\.preload",
    "shell": rb"/bin/sh|/bin/bash|sh -c",
    "base64_blob": rb"[A-Za-z0-9+/]{60,}={0,2}",
}
IOC_RX = {k: re.compile(v, re.I if k not in ("base64_blob",) else 0) for k, v in IOC_RX.items()}
SEG_TYPES = ["LOAD", "DYNAMIC", "INTERP", "NOTE", "PHDR", "TLS", "GNU_EH_FRAME",
             "GNU_STACK", "GNU_RELRO", "GNU_PROPERTY"]
BLOCKS = [("byte_histogram", 256), ("byte_entropy", 256), ("strings", 100), ("linux_iocs", 12),
          ("general", 15), ("header", 40), ("section", 205), ("segments", 16),
          ("imports", 640), ("toolchain", 24), ("opcodes", opcodes.DIM)]
DIM = sum(n for _, n in BLOCKS)
PF_X, PF_W = 1, 2
SHF_WRITE, SHF_EXEC = 1, 4


def _h(n, items, kind="string"):
    return FeatureHasher(n, input_type=kind).transform([items]).toarray()[0]


def _name(e) -> str:
    return str(e).split(".")[-1]


def extract(data: bytes, opcode_cap: int = 512 * 1024) -> tuple[np.ndarray, dict]:
    """Return (feature vector, raw report dict) for an ELF file."""
    s_stats, strings = common.string_stats(data)
    joined = b"\n".join(strings)
    ioc_counts = {k: len(rx.findall(joined)) for k, rx in IOC_RX.items()}
    raw: dict = {"parsed": False, "strings": {k: v for k, v in s_stats.items() if k != "printabledist"},
                 "linux_iocs": ioc_counts}

    parts = [common.byte_histogram(data), common.byte_entropy_histogram(data)]
    div = s_stats["printables"] or 1.0
    parts.append(np.hstack([s_stats["numstrings"], s_stats["avlength"], s_stats["printables"],
                            s_stats["printabledist"] / div, s_stats["entropy"]]))
    parts.append(np.array([ioc_counts[k] for k in IOC_RX], dtype=np.float64))

    try:
        e = lief.ELF.parse(list(data)) if data[:4] == b"\x7fELF" else None
    except Exception:
        e = None
    if e is None:
        head = np.hstack(parts)
        v = np.zeros(DIM, dtype=np.float32)
        v[:head.shape[0]] = head
        v[block_slices()["general"].start] = len(data)  # size only, as EMBER does for unparsable PEs
        return v, raw

    raw["parsed"] = True
    h = e.header
    machine = _name(h.machine_type)
    secs = list(e.sections)
    segs = list(e.segments)
    imported = [s.name for s in e.imported_symbols if s.name]
    exported = [s.name for s in e.exported_symbols if s.name]
    libs = list(e.libraries)
    sec_names = {s.name for s in secs}
    dyn_tags = [_name(d.tag) for d in e.dynamic_entries]
    seg_types = [_name(s.type) for s in segs]
    try:
        overlay = len(e.overlay) if e.has_overlay else 0
    except Exception:
        overlay = 0
    bind_now = "BIND_NOW" in dyn_tags or any(
        _name(d.tag) in ("FLAGS",) and (d.value & 0x8) for d in e.dynamic_entries)
    general = {
        "size": len(data), "is_pie": int(e.is_pie), "is_static": int(not e.has_interpreter),
        "stripped": int(".symtab" not in sec_names), "nx": int(e.has_nx),
        "relro": int("GNU_RELRO" in seg_types), "bind_now": int(bool(bind_now)),
        "n_sections": len(secs), "n_segments": len(segs), "n_imports": len(imported),
        "n_exports": len(exported), "n_libraries": len(libs),
        "rpath": int("RPATH" in dyn_tags or "RUNPATH" in dyn_tags), "overlay": overlay,
        "entry_in_exec_section": 0,
    }

    # sections
    entry = e.entrypoint
    entry_sec = ""
    sec_rows = []
    for s in secs:
        exec_ = bool(s.flags & SHF_EXEC)
        if exec_ and s.virtual_address <= entry < s.virtual_address + s.size:
            entry_sec = s.name
            general["entry_in_exec_section"] = 1
        sec_rows.append({"name": s.name, "size": s.size, "entropy": round(s.entropy, 3),
                         "flags": s.flags, "type": _name(s.type)})
    parts.append(np.array(list(general.values()), dtype=np.float64))
    parts.append(np.hstack([_h(10, [machine]), _h(10, [_name(h.file_type)]),
                            _h(10, [_name(h.identity_os_abi)]),
                            _h(10, [_name(h.identity_class), _name(h.identity_data)])]))
    real = [r for r in sec_rows if r["type"] != "NULL"]
    parts.append(np.hstack([
        [len(real), sum(r["size"] == 0 for r in real), sum(r["name"] == "" for r in real),
         sum(bool(r["flags"] & SHF_EXEC) for r in real), sum(bool(r["flags"] & SHF_WRITE) for r in real)],
        _h(50, [(r["name"], r["size"]) for r in real], "pair"),
        _h(50, [(r["name"], r["entropy"]) for r in real], "pair"),
        _h(50, [f'{r["name"]}:{r["flags"]}' for r in real]),
        _h(50, [entry_sec])]))

    # segments
    counts = [seg_types.count(t) for t in SEG_TYPES]
    other = len(segs) - sum(counts)
    wx = sum(1 for s in segs if (s.flags.value if hasattr(s.flags, "value") else int(s.flags)) & PF_X
             and (s.flags.value if hasattr(s.flags, "value") else int(s.flags)) & PF_W)
    stack_exec = any(_name(s.type) == "GNU_STACK" and int(s.flags.value if hasattr(s.flags, "value") else s.flags) & PF_X for s in segs)
    load_exec = [s for s in segs if _name(s.type) == "LOAD" and int(s.flags.value if hasattr(s.flags, "value") else s.flags) & PF_X]
    exec_bytes = sum(s.physical_size for s in load_exec)
    max_load_entropy = 0.0
    for s in segs:
        if _name(s.type) == "LOAD":
            max_load_entropy = max(max_load_entropy, common.shannon_entropy(bytes(s.content)))
    parts.append(np.array(counts + [other, wx, int(stack_exec), len(load_exec),
                                    common.log1p_safe(exec_bytes), max_load_entropy], dtype=np.float64))

    # imports / exports
    parts.append(np.hstack([_h(64, [l.lower() for l in libs]), _h(512, imported), _h(64, exported)]))

    # toolchain
    comment = b""
    if e.has_section(".comment"):
        comment = bytes(e.get_section(".comment").content)
    is_go = int(any(n in sec_names for n in (".gopclntab", ".go.buildinfo", ".note.go.buildid"))
                or b"Go build ID:" in data[:65536] or b"runtime.gopanic" in data)
    is_rust = int(b"rustc version" in data or b"/rustc/" in data or any(n.startswith("_ZN") and "17h" in n for n in exported[:2000]))
    is_cpp = int(any(n.startswith("_Z") for n in imported) or any("libstdc++" in l for l in libs))
    upx = int(b"UPX!" in data[:4096] or b"UPX!" in data[-4096:] or "UPX0" in sec_names)
    has_debug = int(any(n.startswith(".debug") for n in sec_names))
    build_id = int(".note.gnu.build-id" in sec_names)
    comp_tokens = re.findall(rb"(GCC|clang|rustc|Go|Ubuntu|Debian|Alpine|Linaro|Android|Red Hat)", comment)
    tool = {"go": is_go, "rust": is_rust, "cpp": is_cpp, "upx": upx, "has_comment": int(bool(comment)),
            "debug_info": has_debug, "build_id": build_id, "high_entropy_packed": int(max_load_entropy > 7.2)}
    parts.append(np.hstack([list(tool.values()),
                            _h(16, list({t.decode() for t in comp_tokens}) or ["none"])]))

    # opcodes from executable sections, else executable segments (packed/sectionless files)
    chunks = [(bytes(s.content), s.virtual_address) for s in secs
              if s.flags & SHF_EXEC and s.size and _name(s.type) != "NOBITS"]
    if not chunks:
        chunks = [(bytes(s.content), s.virtual_address) for s in load_exec]
    op_vec, op_info = opcodes.opcode_features(chunks, machine, big_endian=_name(h.identity_data) == "MSB",
                                              cap=opcode_cap)
    parts.append(op_vec)

    v = np.hstack(parts).astype(np.float32)
    assert v.shape == (DIM,), (v.shape, DIM, [p.shape for p in parts])
    raw.update(machine=machine, file_type=_name(h.file_type), entrypoint=entry, entry_section=entry_sec,
               general=general, toolchain=tool, compiler_comment=comment[:200].decode("latin-1"),
               libraries=libs, imports_sample=imported[:200], exports_count=len(exported),
               sections=sec_rows[:64], segments=seg_types, wx_segments=wx, opcodes=op_info)
    return v, raw


def block_slices() -> dict[str, slice]:
    out, i = {}, 0
    for name, n in BLOCKS:
        out[name] = slice(i, i + n)
        i += n
    return out
