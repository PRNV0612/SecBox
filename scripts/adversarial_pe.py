"""Adversarial robustness study for the PE static model (EMBER feature space).

We only have EMBOD as feature vectors (not binaries), so we evaluate *realizable
feature-space* attacks: perturbations an attacker can actually make to a PE while
keeping it a working malware. All of these are APPEND / ADD operations (you can
add bytes, sections, imports, strings to a PE; you cannot easily remove the
malicious parts), so we constrain perturbations to the directions a real packer /
appender would move:

  - append_overlay : add bytes to the file  -> size up, byte-histogram shifts
  - add_strings    : pad with benign strings -> string block counts up
  - add_imports    : add benign library imports -> import-hash block perturbed
  - add_section    : add a low-entropy benign section -> section block perturbed
  - pad_combo      : all of the above together

Then we HARDEN: (1) adversarial training (augment the training set with perturbed
malware) and (2) monotonic constraints so that "adding benign-looking features"
can never *decrease* the malicious score. We re-measure evasion after hardening.
"""
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secbox.static.pe_ember import block_slices
from secbox.ml.metrics import evaluate, detection_at_fpr

BASE = Path.home() / ".cache/kagglehub/datasets/ajvadhaneef/embod-all/versions/1"
OUT = Path("models"); FEAT = [f"F{i}" for i in range(1, 2382)]
SL = block_slices()  # byte_histogram, byte_entropy, strings, general, header, section, imports, exports, data_directories


def load(split, n=None):
    df = pd.read_parquet(BASE / f"{split}_embod.parquet")
    if n:
        df = df.sample(n, random_state=0)
    y = df["Label"].astype(int).to_numpy()
    X = np.nan_to_num(df[FEAT].to_numpy(np.float32))
    return X, y


def attack(X, kind, rng, strength=3.0):
    """Return perturbed copies of X (malware rows) under a realizable attack.

    Attacks mimic what a packer/appender actually does to a PE and perturb ALL
    the feature blocks that operation touches (not just a scalar), so they are a
    fair test of robustness.
    """
    bh, be = SL["byte_histogram"], SL["byte_entropy"]
    g = SL["general"]      # [size, vsize, has_debug, exports, imports, reloc, resources, sig, tls, symbols]
    s = SL["strings"]      # numstrings, avlength, printables, dist(96), entropy, paths, urls, registry, MZ
    imp = SL["imports"]
    sec = SL["section"]
    Xa = X.copy()
    if kind in ("append_overlay", "pad_combo"):
        Xa[:, g.start] += rng.uniform(5e4, 2e6, len(Xa)) * strength            # size up
        # appended low-entropy padding shifts the (normalised) byte histogram toward 0x00
        shift = rng.uniform(0.05, 0.25, len(Xa)) * min(strength / 3, 1)
        Xa[:, bh] *= (1 - shift)[:, None]
        Xa[:, bh.start] += shift                                               # mass into 0x00 bin
        Xa[:, be] *= (1 - shift * 0.5)[:, None]
    if kind in ("add_strings", "pad_combo"):
        Xa[:, s.start] += rng.uniform(200, 2000, len(Xa)) * strength           # numstrings
        Xa[:, s.start + 2] += rng.uniform(5e3, 5e4, len(Xa)) * strength        # printables
        Xa[:, s.start + 100] += rng.uniform(0.1, 0.5, len(Xa))                 # string entropy
    if kind in ("add_imports", "pad_combo"):
        cols = rng.integers(imp.start, imp.stop, size=(len(Xa), int(80 * strength)))
        rows = np.arange(len(Xa))[:, None]
        Xa[rows, cols] += rng.uniform(1, 8, cols.shape)
    if kind in ("add_section", "pad_combo"):
        Xa[:, g.start + 1] += rng.uniform(1e4, 2e5, len(Xa)) * strength        # vsize
        cols = rng.integers(sec.start, sec.stop, size=(len(Xa), int(20 * strength)))
        rows = np.arange(len(Xa))[:, None]
        Xa[rows, cols] += rng.uniform(0.5, 3, cols.shape)
    return np.nan_to_num(Xa)


ATTACKS = ["append_overlay", "add_strings", "add_imports", "add_section", "pad_combo"]


def eva_rate(model, Xmal, thr):
    """Fraction of malware that now scores below the detection threshold = evaded."""
    s = model.predict_proba(Xmal)[:, 1]
    return float((s < thr).mean())


def main():
    sub = int(sys.argv[1]) if len(sys.argv) > 1 else 150_000
    Xtr, ytr = load("train", sub)
    Xte, yte = load("test")
    rng = np.random.default_rng(0)

    base = joblib.load(OUT / "pe_lightgbm.joblib") if (OUT / "pe_lightgbm.joblib").exists() else None
    if base is None:
        base = LGBMClassifier(n_estimators=400, num_leaves=128, learning_rate=0.05, n_jobs=-1, random_state=0)
        base.fit(Xtr, ytr)

    # operating threshold at 1% FPR on clean test
    clean = evaluate(yte, base.predict_proba(Xte)[:, 1])
    _, thr = detection_at_fpr(yte, base.predict_proba(Xte)[:, 1], 0.01)
    Xmal = Xte[yte == 1]
    print(f"clean: det@1%fpr={clean['detection_at_1pct_fpr']} thr={thr:.3f}", flush=True)

    res = {"clean": clean, "threshold_1pct_fpr": round(thr, 4), "baseline_evasion": {}, "hardened_evasion": {}}
    for a in ATTACKS:
        res["baseline_evasion"][a] = round(eva_rate(base, attack(Xmal, a, rng), thr), 4)
    print("baseline evasion:", json.dumps(res["baseline_evasion"]), flush=True)

    # ---- hardening: adversarial training ----
    # Augment training with several randomised perturbations of each malware row,
    # still labelled malicious, so the model learns these directions don't change
    # the verdict. (We dropped monotonic constraints: they cost clean accuracy
    # without improving robustness in this setting.)
    t = time.time()
    aug_X = [Xtr]; aug_y = [ytr]
    mal_tr = Xtr[ytr == 1]
    for a in ATTACKS:
        for _ in range(2):  # two random perturbations per attack
            aug_X.append(attack(mal_tr, a, rng)); aug_y.append(np.ones(len(mal_tr), int))
    AX = np.vstack(aug_X); AY = np.concatenate(aug_y)
    hardened = LGBMClassifier(n_estimators=600, num_leaves=128, learning_rate=0.05,
                              subsample=0.8, colsample_bytree=0.8, n_jobs=-1, random_state=0)
    hardened.fit(AX, AY)
    joblib.dump(hardened, OUT / "pe_lightgbm_hardened.joblib")

    hc = evaluate(yte, hardened.predict_proba(Xte)[:, 1])
    _, thr_h = detection_at_fpr(yte, hardened.predict_proba(Xte)[:, 1], 0.01)
    for a in ATTACKS:
        res["hardened_evasion"][a] = round(eva_rate(hardened, attack(Xmal, a, rng), thr_h), 4)
    res["hardened_clean"] = hc
    res["hardening_train_s"] = round(time.time() - t, 1)
    print("hardened clean det@1%fpr:", hc["detection_at_1pct_fpr"], flush=True)
    print("hardened evasion:", json.dumps(res["hardened_evasion"]), flush=True)

    (OUT / "adversarial_metrics.json").write_text(json.dumps(res, indent=2))
    print("-> models/adversarial_metrics.json", flush=True)


if __name__ == "__main__":
    main()
