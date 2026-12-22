"""Static analysis entry point: detect format, extract features, build report."""
from __future__ import annotations

import time
from pathlib import Path

import numpy as np

from . import common, elf_features, pe_ember, yara_scan

# Windows API groups that matter for triage (imports are matched case-insensitively)
PE_API_GROUPS = {
    "process_injection": ["virtualallocex", "writeprocessmemory", "createremotethread",
                          "ntmapviewofsection", "queueuserapc", "setthreadcontext",
                          "ntunmapviewofsection", "rtlcreateuserthread"],
    "anti_debug": ["isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
                   "outputdebugstring", "gettickcount", "queryperformancecounter"],
    "keylogging": ["setwindowshookex", "getasynckeystate", "getkeystate"],
    "crypto": ["cryptencrypt", "cryptacquirecontext", "bcryptencrypt", "cryptgenrandom"],
    "network": ["internetopen", "internetconnect", "httpsendrequest", "urldownloadtofile",
                "winhttpopen", "wsastartup", "connect", "send", "recv"],
    "persistence": ["regsetvalueex", "regcreatekeyex", "createservice", "startservice"],
    "dynamic_resolution": ["loadlibrary", "getprocaddress", "ldrgetprocedureaddress"],
}


def detect_format(data: bytes) -> str:
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"MZ":
        return "pe"
    return "unknown"


def _pe_api_groups(imports: dict) -> dict:
    names = {f.lower().rstrip("aw") if f.lower().endswith(("a", "w")) else f.lower()
             for fns in imports.values() for f in fns}
    names |= {f.lower() for fns in imports.values() for f in fns}
    out = {}
    for group, apis in PE_API_GROUPS.items():
        hit = sorted({a for a in apis if any(n.startswith(a) for n in names)})
        if hit:
            out[group] = hit
    return out


def analyze_bytes(data: bytes, name: str = "", run_yara: bool = True) -> tuple[dict, np.ndarray | None]:
    t0 = time.perf_counter()
    fmt = detect_format(data)
    report: dict = {
        "file": {"name": name, "size": len(data), "type": fmt, "hash": common.hashes(data),
                 "entropy": round(common.shannon_entropy(data), 4)},
        "iocs": common.iocs(data),
    }
    vec = None
    if fmt == "pe":
        vec, raw = pe_ember.extract(data)
        hdr = raw["header"] or {}
        report["pe"] = {
            "parsed": raw["parsed"],
            "machine": hdr.get("coff", {}).get("machine"),
            "timestamp": hdr.get("coff", {}).get("timestamp"),
            "characteristics": hdr.get("coff", {}).get("characteristics"),
            "subsystem": hdr.get("optional", {}).get("subsystem"),
            "dll_characteristics": hdr.get("optional", {}).get("dll_characteristics"),
            "general": raw["general"],
            "entry_section": raw["section"]["entry"],
            "sections": [{k: (round(v, 3) if isinstance(v, float) else v) for k, v in s.items()}
                         for s in raw["section"]["sections"]],
            "libraries": sorted(raw["imports"]),
            "import_count": sum(len(v) for v in raw["imports"].values()),
            "suspicious_api_groups": _pe_api_groups(raw["imports"]),
            "exports_count": len(raw["exports"]),
            "high_entropy_sections": [s["name"] for s in raw["section"]["sections"] if s["entropy"] > 7.2],
        }
        report["features"] = {"kind": "ember_v2", "dim": pe_ember.DIM}
    elif fmt == "elf":
        vec, raw = elf_features.extract(data)
        report["elf"] = raw
        report["features"] = {"kind": "secbox_elf_v1", "dim": elf_features.DIM}
    if run_yara:
        report["yara"] = yara_scan.scan(data)
    report["timing_ms"] = {"static": round((time.perf_counter() - t0) * 1000, 2)}
    return report, vec


def analyze_file(path: str | Path, run_yara: bool = True):
    p = Path(path)
    return analyze_bytes(p.read_bytes(), p.name, run_yara=run_yara)
