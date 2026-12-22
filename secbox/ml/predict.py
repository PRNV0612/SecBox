"""Load trained models and score a file / run. Lazily loaded and cached."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

import numpy as np

MODELS = Path(__file__).resolve().parents[2] / "models"


@lru_cache(maxsize=None)
def _load(name: str):
    import joblib
    p = MODELS / name
    return joblib.load(p) if p.exists() else None


# Which model each file type uses, best first (by the evaluation in docs/results.md):
#   PE      - LightGBM is clearly better on the large EMBOD benchmark.
#   ELF     - RandomForest generalises far better to unseen malware families
#             (leave-one-family-out AUC 0.98 vs 0.85, no false positives).
#   dynamic - LightGBM.
PREFERENCE = {
    "pe": ("lightgbm", "randomforest"),
    "elf": ("randomforest", "lightgbm"),
    "dynamic": ("lightgbm", "randomforest"),
}


def _best(prefix: str):
    """The preferred model for this file type that is installed, else the fallback."""
    for kind in PREFERENCE.get(prefix, ("lightgbm", "randomforest")):
        m = _load(f"{prefix}_{kind}.joblib")
        if m is not None:
            return m
    return None


def score_pe(vec: np.ndarray) -> float | None:
    m = _best("pe")
    return float(m.predict_proba(vec.reshape(1, -1))[0, 1]) if m is not None else None


def score_elf_static(vec: np.ndarray) -> float | None:
    m = _best("elf")
    return float(m.predict_proba(vec.reshape(1, -1))[0, 1]) if m is not None else None


def score_dynamic(vec: np.ndarray) -> float | None:
    m = _best("dynamic")
    return float(m.predict_proba(vec.reshape(1, -1))[0, 1]) if m is not None else None
