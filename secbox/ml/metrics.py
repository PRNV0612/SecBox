"""Shared evaluation metrics, including the AV-industry metric of detection rate
at a fixed low false-positive rate."""
from __future__ import annotations

import numpy as np
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)


def detection_at_fpr(y_true, scores, target_fpr=0.01) -> tuple[float, float]:
    """Highest TPR achievable while FPR <= target_fpr, and the threshold used."""
    y_true = np.asarray(y_true)
    s = np.asarray(scores, dtype=float)
    order = np.argsort(-s, kind="stable")
    yt, ss = y_true[order], s[order]
    P, N = yt.sum(), (1 - yt).sum()
    tp = np.cumsum(yt)
    fp = np.cumsum(1 - yt)
    # A real threshold can't split samples that share a score, so only the last
    # position of each run of equal scores is a valid cut-off.
    last_of_tie = np.r_[ss[1:] != ss[:-1], True]
    fpr = fp / max(N, 1)
    tpr = tp / max(P, 1)
    ok = np.where(last_of_tie & (fpr <= target_fpr))[0]
    if len(ok) == 0:
        return 0.0, 1.0
    i = ok[-1]
    return float(tpr[i]), float(ss[i])


def evaluate(y_true, scores, threshold=0.5) -> dict:
    y_pred = (np.asarray(scores) >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    det1, thr1 = detection_at_fpr(y_true, scores, 0.01)
    det01, _ = detection_at_fpr(y_true, scores, 0.001)
    return {
        "accuracy": round(accuracy_score(y_true, y_pred), 4),
        "precision": round(precision_score(y_true, y_pred, zero_division=0), 4),
        "recall": round(recall_score(y_true, y_pred, zero_division=0), 4),
        "f1": round(f1_score(y_true, y_pred, zero_division=0), 4),
        "roc_auc": round(roc_auc_score(y_true, scores), 4) if len(set(y_true)) > 1 else None,
        "detection_at_1pct_fpr": round(det1, 4),
        "detection_at_0.1pct_fpr": round(det01, 4),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "n": int(len(y_true)),
    }
