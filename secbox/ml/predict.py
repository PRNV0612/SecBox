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


def _best(prefix: str):
    """Prefer LightGBM, fall back to RandomForest."""
    return _load(f"{prefix}_lightgbm.joblib") or _load(f"{prefix}_randomforest.joblib")


def score_pe(vec: np.ndarray) -> float | None:
    m = _best("pe")
    return float(m.predict_proba(vec.reshape(1, -1))[0, 1]) if m is not None else None


def score_elf_static(vec: np.ndarray) -> float | None:
    m = _best("elf")
    return float(m.predict_proba(vec.reshape(1, -1))[0, 1]) if m is not None else None


def score_dynamic(vec: np.ndarray) -> float | None:
    m = _best("dynamic")
    return float(m.predict_proba(vec.reshape(1, -1))[0, 1]) if m is not None else None
