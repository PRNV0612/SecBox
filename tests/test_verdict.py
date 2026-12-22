import numpy as np

from secbox.ml.metrics import detection_at_fpr, evaluate
from secbox.verdict import assess


def test_detection_at_fpr_perfect():
    y = [0, 0, 0, 0, 1, 1, 1, 1]
    s = [0.1, 0.2, 0.3, 0.4, 0.6, 0.7, 0.8, 0.9]
    tpr, thr = detection_at_fpr(y, s, 0.01)
    assert tpr == 1.0


def test_evaluate_keys():
    y = [0, 1, 0, 1, 0, 1]
    s = [0.2, 0.8, 0.3, 0.7, 0.1, 0.9]
    m = evaluate(y, s)
    assert m["accuracy"] == 1.0 and m["roc_auc"] == 1.0
    assert "detection_at_1pct_fpr" in m and m["confusion"]["tp"] == 3


def test_verdict_rule_floor_overrides_missing_model():
    # no models loaded in CI -> verdict must still fire on a high-severity YARA hit
    report = {"file": {"type": "elf"}, "yara": [
        {"rule": "SECBOX_Cryptominer", "severity": "high", "description": ""}]}
    v = assess(report, vector=None)
    assert v["label"] == "malicious" and v["score"] >= 0.85
    assert any("Cryptominer" in r for r in v["reasons"])


def test_verdict_benign_when_no_signal():
    report = {"file": {"type": "txt"}, "yara": []}
    v = assess(report, vector=None)
    assert v["label"] == "unknown" and "note" in v


def test_verdict_behaviour_floor():
    report = {"file": {"type": "elf"}, "yara": []}
    dyn = {"behaviours": [{"behaviour": "mass_file_transformation", "severity": "high"}]}
    v = assess(report, vector=None, dynamic_report=dyn)
    assert v["label"] == "malicious" and v["score"] >= 0.85
