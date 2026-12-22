"""YARA scanning with YARA-Forge (core) + SecBox's own rules."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yara

ROOT = Path(__file__).resolve().parents[2] / "rules"
SEVERITY_SCORE = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@lru_cache(maxsize=1)
def _rules() -> list[tuple[str, yara.Rules]]:
    out = []
    compiled = ROOT / "yara-forge-core.compiled"
    if compiled.exists():
        out.append(("yara-forge", yara.load(str(compiled))))
    else:
        src = next(ROOT.glob("yara-forge/**/*.yar"), None)
        if src:
            out.append(("yara-forge", yara.compile(filepath=str(src))))
    own = ROOT / "secbox.yar"
    if own.exists():
        out.append(("secbox", yara.compile(filepath=str(own))))
    return out


def _severity(meta: dict, source: str) -> str:
    sev = str(meta.get("severity", "")).lower()
    if sev in SEVERITY_SCORE:
        return sev
    # YARA-Forge rules carry a 0-100 "score"
    try:
        s = int(meta.get("score", 0))
    except (TypeError, ValueError):
        s = 0
    return "critical" if s >= 80 else "high" if s >= 70 else "medium" if s >= 50 else "low"


def scan(data: bytes, timeout: int = 30) -> list[dict]:
    hits = []
    for source, rules in _rules():
        for m in rules.match(data=data, timeout=timeout):
            hits.append({"rule": m.rule, "source": source, "severity": _severity(m.meta, source),
                         "description": m.meta.get("description", ""),
                         "attack": m.meta.get("attack", ""),
                         "author": m.meta.get("author", "")})
    return hits
