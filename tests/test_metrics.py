import numpy as np

from secbox.ml.metrics import detection_at_fpr, evaluate


def test_detection_at_fpr_continuous():
    y = np.array([1, 1, 1, 0, 0, 0, 0, 0, 0, 0])
    s = np.array([0.9, 0.8, 0.3, 0.7, 0.2, 0.1, 0.1, 0.05, 0.04, 0.01])
    # with FPR 0: only the scores above every benign (0.9, 0.8) can be caught
    tpr, thr = detection_at_fpr(y, s, 0.0)
    assert tpr == 2 / 3 and thr == 0.8


def test_detection_at_fpr_does_not_split_ties():
    # a two-valued model: all malware AND one benign share the top score, so no
    # threshold catches any malware without that false positive
    y = np.array([1, 1, 1, 0, 0, 0, 0])
    s = np.array([0.52, 0.52, 0.52, 0.52, 0.47, 0.47, 0.47])
    tpr, _ = detection_at_fpr(y, s, 0.0)
    assert tpr == 0.0          # the old code reported 1.0 here
    tpr, thr = detection_at_fpr(y, s, 0.25)
    assert tpr == 1.0 and thr == 0.52


def test_evaluate_shape():
    r = evaluate([0, 1, 0, 1], [0.1, 0.9, 0.2, 0.6])
    assert r["roc_auc"] == 1.0 and r["accuracy"] == 1.0
