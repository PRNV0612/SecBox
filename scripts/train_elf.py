"""Train the ELF malware classifier (LightGBM + RandomForest) on SecBox ELF
features. Benign = compiled benignware + container-image binaries; malware =
Labeled-Elfs (Mirai/BASHLITE/lightaidra/...), features extracted statically.

Group-aware split: Labeled-Elfs compiles the same program many ways and malware
comes in families, so a random split would leak. We group by program/family and
keep every variant of a group entirely in train OR test.
"""
import json
import re
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier, early_stopping, log_evaluation
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secbox.ml.metrics import evaluate

OUT = Path("models"); OUT.mkdir(exist_ok=True)


def group_key(name: str, label: int) -> str:
    """Program (benign) or malware family, so variants don't split across sets."""
    parts = name.split("__")
    if len(parts) >= 10:
        return f"{'mal' if label else 'ben'}:{parts[-2]}"  # package/family token
    return f"{'mal' if label else 'ben'}:{name[:16]}"       # sha-named image binary


def main():
    df = pd.read_parquet(sys.argv[1] if len(sys.argv) > 1 else "data/elf/elf.parquet")
    # Restrict to x86-64: that is the only architecture with both benign AND
    # malware here, so the classifier can't cheat by learning "architecture ==
    # label". ARM/AArch64 benign are kept for separate false-positive testing.
    before = len(df)
    df = df[df["machine"] == "X86_64"].reset_index(drop=True)
    print(f"filtered to x86-64: {len(df)}/{before}", flush=True)
    feat = [c for c in df.columns if c.startswith("f") and c[1:].isdigit()]
    X = np.nan_to_num(df[feat].to_numpy(np.float32))
    y = df["label"].to_numpy(int)
    groups = [group_key(n, l) for n, l in zip(df["name"], y)]
    print(f"{len(df)} ELFs, {y.mean():.3f} malware, {len(set(groups))} groups", flush=True)

    gss = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=0)
    tr, te = next(gss.split(X, y, groups))
    # validation split (group-aware) from train
    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.1, random_state=1)
    trg = [groups[i] for i in tr]
    tri, vai = next(gss2.split(X[tr], y[tr], trg))
    Xtr, ytr = X[tr][tri], y[tr][tri]
    Xva, yva = X[tr][vai], y[tr][vai]
    Xte, yte = X[te], y[te]
    print(f"train {len(Xtr)} ({ytr.mean():.3f}), val {len(Xva)}, test {len(Xte)} ({yte.mean():.3f})", flush=True)

    results = {}
    t = time.time()
    lgb = LGBMClassifier(n_estimators=800, learning_rate=0.05, num_leaves=128,
                         subsample=0.8, colsample_bytree=0.8, reg_lambda=1.0,
                         class_weight="balanced", n_jobs=-1, random_state=0)
    lgb.fit(Xtr, ytr, eval_set=[(Xva, yva)], eval_metric="auc",
            callbacks=[early_stopping(50), log_evaluation(0)])
    results["lightgbm"] = evaluate(yte, lgb.predict_proba(Xte)[:, 1])
    results["lightgbm"]["train_s"] = round(time.time() - t, 1)
    joblib.dump(lgb, OUT / "elf_lightgbm.joblib")
    print("LGBM:", json.dumps(results["lightgbm"]), flush=True)

    t = time.time()
    rf = RandomForestClassifier(n_estimators=300, max_depth=None, n_jobs=-1,
                                max_features="sqrt", min_samples_leaf=2,
                                class_weight="balanced", random_state=0)
    rf.fit(Xtr, ytr)
    results["randomforest"] = evaluate(yte, rf.predict_proba(Xte)[:, 1])
    results["randomforest"]["train_s"] = round(time.time() - t, 1)
    joblib.dump(rf, OUT / "elf_randomforest.joblib")
    print("RF:", json.dumps(results["randomforest"]), flush=True)

    (OUT / "elf_metrics.json").write_text(json.dumps(results, indent=2))
    print("metrics -> models/elf_metrics.json", flush=True)


if __name__ == "__main__":
    main()
