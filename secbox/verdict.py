"""Fuse all SecBox signals into one verdict with an explanation.

Signals, per file type:
  PE  : static ML score + YARA
  ELF : static ML score + YARA (+ dynamic ML score & behaviour grammar if detonated)

Fusion is a transparent, documented scheme rather than a black box, so the report
can always say *why*:
  * base = the ML score for the file type (static), or the max of static & dynamic
    when a detonation ran;
  * a high-severity YARA hit or grammar behaviour raises the score to at least a
    floor (rule override), because a confirmed malicious pattern shouldn't be
    out-voted by a borderline model score;
  * the final label is malicious if score >= 0.5.
"""
from __future__ import annotations

from .ml import predict
from .static import analyzer

SEV_FLOOR = {"critical": 0.95, "high": 0.85, "medium": 0.6, "low": 0.0, "none": 0.0}


def _rule_floor(yara_hits, behaviours) -> tuple[float, list[str]]:
    floor, why = 0.0, []
    for h in yara_hits:
        f = SEV_FLOOR.get(h.get("severity", "low"), 0.0)
        if f > floor:
            floor = f
        if f >= 0.6:
            why.append(f"YARA:{h['rule']}({h['severity']})")
    for b in behaviours or []:
        f = SEV_FLOOR.get(b.get("severity", "none"), 0.0)
        if f > floor:
            floor = f
        if f >= 0.6:
            why.append(f"behaviour:{b['behaviour']}({b['severity']})")
    return floor, why


def assess(report: dict, vector, dynamic_report: dict | None = None,
           dynamic_vector=None) -> dict:
    ftype = report["file"]["type"]
    static_score = None
    if vector is not None:
        static_score = predict.score_pe(vector) if ftype == "pe" else \
            predict.score_elf_static(vector) if ftype == "elf" else None

    dyn_score = None
    if dynamic_vector is not None:
        dyn_score = predict.score_dynamic(dynamic_vector)

    model_scores = [s for s in (static_score, dyn_score) if s is not None]
    base = max(model_scores) if model_scores else 0.0

    behaviours = (dynamic_report or {}).get("behaviours")
    floor, why = _rule_floor(report.get("yara", []), behaviours)
    score = max(base, floor)

    verdict = {
        "label": "malicious" if score >= 0.5 else "benign" if model_scores or why else "unknown",
        "score": round(score, 4),
        "components": {"static_ml": static_score, "dynamic_ml": dyn_score,
                       "rule_floor": round(floor, 3) if floor else 0.0},
        "reasons": why[:12],
        "models_available": bool(model_scores),
    }
    if not model_scores and not why:
        verdict["note"] = "no trained model for this file type and no rule hits; see static report"
    return verdict


def analyze_file(path: str, detonate: bool = False, timeout_s: int = 40) -> dict:
    report, vec = analyzer.analyze_file(path)
    dyn_report = dyn_vec = None
    if detonate and report["file"]["type"] == "elf":
        from .dynamic.runner import Sandbox
        res = Sandbox().run_sample(path, timeout_s=timeout_s, stage_docs=True)
        dyn_report, dyn_vec = res.report, res.vector
        import numpy as np
        dyn_vec = np.asarray(dyn_vec)
    report["verdict"] = assess(report, vec, dyn_report, dyn_vec)
    if dyn_report is not None:
        report["dynamic"] = dyn_report
    return report
