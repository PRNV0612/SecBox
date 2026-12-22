"""EMBER v2 (2381-dim) PE feature extractor, reimplemented on LIEF >= 0.15.

Follows the feature specification of Anderson & Roth, "EMBER: An Open Dataset
for Training Static PE Malware Machine Learning Models" (2018), feature
version 2, so vectors are compatible with models trained on EMBER/BODMAS
(EMBOD). Block order and sizes:

    ByteHistogram 256 | ByteEntropyHistogram 256 | Strings 104 | General 10 |
    Header 62 | Section 255 | Imports 1280 | Exports 128 | DataDirectories 30

Deliberate compatibility choices
- Enum/flag *names* are taken from fixed tables that use the names LIEF 0.9
  printed in 2018 (e.g. CHARA_32BIT_MACHINE, DYNAMIC_BASE). Modern LIEF renames
  some of them; since names are hashed into features, a rename would silently
  move values to different hash buckets.
- EMBER's own quirk of hashing the entry-section *name string* character by
  character is preserved on purpose.
Residual drift vs. LIEF 0.9 (parser behaviour on malformed files) is measured
separately by scripts/measure_ember_drift.py.
"""
from __future__ import annotations

import re

import numpy as np
import lief
from sklearn.feature_extraction import FeatureHasher

from . import common

lief.logging.disable()

DIM = 2381
_URLS = re.compile(rb"https?://", re.I)
BLOCKS = [("byte_histogram", 256), ("byte_entropy", 256), ("strings", 104),
          ("general", 10), ("header", 62), ("section", 255), ("imports", 1280),
          ("exports", 128), ("data_directories", 30)]

# --- 2018 (LIEF 0.9) flag names, keyed by bit value --------------------------
HEADER_CHARACTERISTICS = {
    0x0001: "RELOCS_STRIPPED", 0x0002: "EXECUTABLE_IMAGE", 0x0004: "LINE_NUMS_STRIPPED",
    0x0008: "LOCAL_SYMS_STRIPPED", 0x0010: "AGGRESSIVE_WS_TRIM", 0x0020: "LARGE_ADDRESS_AWARE",
    0x0080: "BYTES_REVERSED_LO", 0x0100: "CHARA_32BIT_MACHINE", 0x0200: "DEBUG_STRIPPED",
    0x0400: "REMOVABLE_RUN_FROM_SWAP", 0x0800: "NET_RUN_FROM_SWAP", 0x1000: "SYSTEM",
    0x2000: "DLL", 0x4000: "UP_SYSTEM_ONLY", 0x8000: "BYTES_REVERSED_HI",
}
DLL_CHARACTERISTICS = {
    0x0020: "HIGH_ENTROPY_VA", 0x0040: "DYNAMIC_BASE", 0x0080: "FORCE_INTEGRITY",
    0x0100: "NX_COMPAT", 0x0200: "NO_ISOLATION", 0x0400: "NO_SEH", 0x0800: "NO_BIND",
    0x1000: "APPCONTAINER", 0x2000: "WDM_DRIVER", 0x4000: "GUARD_CF",
    0x8000: "TERMINAL_SERVER_AWARE",
}
SECTION_CHARACTERISTICS = {
    0x00000008: "TYPE_NO_PAD", 0x00000020: "CNT_CODE", 0x00000040: "CNT_INITIALIZED_DATA",
    0x00000080: "CNT_UNINITIALIZED_DATA", 0x00000100: "LNK_OTHER", 0x00000200: "LNK_INFO",
    0x00000800: "LNK_REMOVE", 0x00001000: "LNK_COMDAT", 0x00008000: "GPREL",
    0x00020000: "MEM_PURGEABLE", 0x00040000: "MEM_LOCKED", 0x00080000: "MEM_PRELOAD",
    0x01000000: "LNK_NRELOC_OVFL", 0x02000000: "MEM_DISCARDABLE", 0x04000000: "MEM_NOT_CACHED",
    0x08000000: "MEM_NOT_PAGED", 0x10000000: "MEM_SHARED", 0x20000000: "MEM_EXECUTE",
    0x40000000: "MEM_READ", 0x80000000: "MEM_WRITE",
}
MAGIC = {0x10B: "PE32", 0x20B: "PE32_PLUS"}


def _flags(value: int, table: dict) -> list[str]:
    return [name for bit, name in table.items() if value & bit]


def _enum_name(e) -> str:
    return str(e).split(".")[-1]


def _hash(n: int, items, input_type="string") -> np.ndarray:
    return FeatureHasher(n, input_type=input_type).transform([items]).toarray()[0]


# ----------------------------------------------------------------- raw parse


def raw_features(data: bytes) -> dict:
    """Parse once and return EMBER's raw (JSON-able) feature dict."""
    try:
        b = lief.PE.parse(list(data)) if data[:2] == b"MZ" else None
    except Exception:  # LIEF raises on some malformed inputs
        b = None

    s_stats, strings = common.string_stats(data)
    joined = b"".join(strings)
    raw = {
        "strings": {**s_stats,
                    "paths": len(common.IOC_PATTERNS["win_paths"].findall(joined)),
                    "urls": len(_URLS.findall(joined)),
                    "registry": joined.count(b"HKEY_"),
                    "MZ": joined.count(b"MZ")},
        "general": {"size": len(data), "vsize": 0, "has_debug": 0, "exports": 0, "imports": 0,
                    "has_relocations": 0, "has_resources": 0, "has_signature": 0, "has_tls": 0,
                    "symbols": 0},
        "header": None, "section": {"entry": "", "sections": []},
        "imports": {}, "exports": [], "datadirectories": [], "parsed": b is not None,
    }
    if b is None:
        return raw

    g = raw["general"]
    g.update(vsize=b.virtual_size, has_debug=int(b.has_debug),
             exports=len(b.exported_functions), imports=len(b.imported_functions),
             has_relocations=int(b.has_relocations), has_resources=int(b.has_resources),
             has_signature=int(b.has_signatures), has_tls=int(b.has_tls),
             symbols=len(b.symbols))

    h, o = b.header, b.optional_header
    raw["header"] = {
        "coff": {"timestamp": h.time_date_stamps, "machine": _enum_name(h.machine),
                 "characteristics": _flags(h.characteristics, HEADER_CHARACTERISTICS)},
        "optional": {
            "subsystem": _enum_name(o.subsystem),
            "dll_characteristics": _flags(o.dll_characteristics, DLL_CHARACTERISTICS),
            "magic": MAGIC.get(int(o.magic.value) if hasattr(o.magic, "value") else int(o.magic),
                               _enum_name(o.magic)),
            "major_image_version": o.major_image_version, "minor_image_version": o.minor_image_version,
            "major_linker_version": o.major_linker_version, "minor_linker_version": o.minor_linker_version,
            "major_operating_system_version": o.major_operating_system_version,
            "minor_operating_system_version": o.minor_operating_system_version,
            "major_subsystem_version": o.major_subsystem_version,
            "minor_subsystem_version": o.minor_subsystem_version,
            "sizeof_code": o.sizeof_code, "sizeof_headers": o.sizeof_headers,
            "sizeof_heap_commit": o.sizeof_heap_commit,
        },
    }

    # entry section, else first executable section (EMBER v2 behaviour)
    entry = ""
    try:
        sec = b.section_from_rva(o.addressof_entrypoint)
        if sec is not None:
            entry = sec.name
    except Exception:
        sec = None
    if not entry:
        for s in b.sections:
            if s.characteristics & 0x20000000:
                entry = s.name
                break
    raw["section"] = {"entry": entry, "sections": [
        {"name": s.name, "size": s.size, "entropy": s.entropy, "vsize": s.virtual_size,
         "props": _flags(s.characteristics, SECTION_CHARACTERISTICS)} for s in b.sections]}

    imports: dict[str, list[str]] = {}
    for lib in b.imports:
        lst = imports.setdefault(lib.name, [])
        for e in lib.entries:
            lst.append(f"ordinal{e.ordinal}" if e.is_ordinal else e.name[:10000])
    raw["imports"] = imports
    raw["exports"] = [f.name[:10000] for f in b.exported_functions]
    raw["datadirectories"] = [{"size": d.size, "virtual_address": d.rva}
                              for d in list(b.data_directories)[:15]]
    return raw


# ---------------------------------------------------------- vectorisation


def vectorize(raw: dict, data: bytes) -> np.ndarray:
    parts = [common.byte_histogram(data), common.byte_entropy_histogram(data)]

    s = raw["strings"]
    div = s["printables"] if s["printables"] > 0 else 1.0
    parts.append(np.hstack([s["numstrings"], s["avlength"], s["printables"],
                            np.asarray(s["printabledist"]) / div, s["entropy"],
                            s["paths"], s["urls"], s["registry"], s["MZ"]]))

    g = raw["general"]
    parts.append(np.array([g["size"], g["vsize"], g["has_debug"], g["exports"], g["imports"],
                           g["has_relocations"], g["has_resources"], g["has_signature"],
                           g["has_tls"], g["symbols"]], dtype=np.float64))

    hd = raw["header"]
    if hd is None:
        parts.append(np.zeros(62))
    else:
        c, o = hd["coff"], hd["optional"]
        parts.append(np.hstack([
            c["timestamp"], _hash(10, [c["machine"]]), _hash(10, c["characteristics"]),
            _hash(10, [o["subsystem"]]), _hash(10, o["dll_characteristics"]), _hash(10, [o["magic"]]),
            o["major_image_version"], o["minor_image_version"], o["major_linker_version"],
            o["minor_linker_version"], o["major_operating_system_version"],
            o["minor_operating_system_version"], o["major_subsystem_version"],
            o["minor_subsystem_version"], o["sizeof_code"], o["sizeof_headers"],
            o["sizeof_heap_commit"]]))

    sec = raw["section"]
    ss = sec["sections"]
    general = [len(ss), sum(1 for x in ss if x["size"] == 0), sum(1 for x in ss if x["name"] == ""),
               sum(1 for x in ss if "MEM_READ" in x["props"] and "MEM_EXECUTE" in x["props"]),
               sum(1 for x in ss if "MEM_WRITE" in x["props"])]
    entry_props = [p for x in ss for p in x["props"] if x["name"] == sec["entry"]]
    parts.append(np.hstack([
        general,
        _hash(50, [(x["name"], x["size"]) for x in ss], "pair"),
        _hash(50, [(x["name"], x["entropy"]) for x in ss], "pair"),
        _hash(50, [(x["name"], x["vsize"]) for x in ss], "pair"),
        _hash(50, list(sec["entry"])),  # EMBER quirk: hashes the name char-by-char
        _hash(50, entry_props)]))

    imp = raw["imports"]
    libs = list({l.lower() for l in imp})
    funcs = [lib.lower() + ":" + e for lib, el in imp.items() for e in el]
    parts.append(np.hstack([_hash(256, libs), _hash(1024, funcs)]))
    parts.append(_hash(128, raw["exports"]))

    dd = np.zeros(30)
    for i, d in enumerate(raw["datadirectories"][:15]):
        dd[2 * i], dd[2 * i + 1] = d["size"], d["virtual_address"]
    parts.append(dd)

    v = np.hstack(parts).astype(np.float32)
    assert v.shape == (DIM,), v.shape
    return v


def extract(data: bytes) -> tuple[np.ndarray, dict]:
    raw = raw_features(data)
    return vectorize(raw, data), raw


def block_slices() -> dict[str, slice]:
    out, i = {}, 0
    for name, n in BLOCKS:
        out[name] = slice(i, i + n)
        i += n
    return out
