"""Train the PE malware classifier on EMBOD (EMBER+BODMAS, 2381-dim vectors).

Trains LightGBM and RandomForest and reports a comparison on the held-out test
split. Uses EMBOD's own train/test parquet files (no leakage). RandomForest is
trained on a subsample to fit in RAM; LightGBM uses the full train set.
"""
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secbox.ml.metrics import evaluate

BASE = Path.home() / ".cache/kagglehub/datasets/ajvadhaneef/embod-all/versions/1"
OUT = Path("models"); OUT.mkdir(exist_ok=True)
FEAT = [f"F{i}" for i in range(1, 2382)]


def load(split):
    df = pd.read_parquet(BASE / f"{split}_embod.parquet")
    y = df["Label"].astype(int).to_numpy()
    X = df[FEAT].to_numpy(dtype=np.float32)
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    return X, y


def main():
    t0 = time.time()
    print("loading EMBOD...", flush=True)
    Xtr, ytr = load("train")
    Xte, yte = load("test")
    print(f"train {Xtr.shape} ({ytr.mean():.3f} mal), test {Xte.shape} ({yte.mean():.3f} mal), "
          f"loaded in {time.time()-t0:.0f}s", flush=True)

    # small validation slice from train for early stopping
    Xt, Xv, yt, yv = train_test_split(Xtr, ytr, test_size=0.05, random_state=0, stratify=ytr)
    results = {}

    print("training LightGBM...", flush=True)
    t = time.time()
    lgb = LGBMClassifier(n_estimators=600, learning_rate=0.05, num_leaves=128,
                         max_depth=-1, subsample=0.8, colsample_bytree=0.8,
                         reg_lambda=1.0, n_jobs=-1, random_state=0)
    from lightgbm import early_stopping, log_evaluation
    lgb.fit(Xt, yt, eval_set=[(Xv, yv)], eval_metric="auc",
            callbacks=[early_stopping(50), log_evaluation(0)])
    lgb_s = lgb.predict_proba(Xte)[:, 1]
    results["lightgbm"] = evaluate(yte, lgb_s)
    results["lightgbm"]["train_s"] = round(time.time() - t, 1)
    results["lightgbm"]["best_iteration"] = int(lgb.best_iteration_ or lgb.n_estimators)
    joblib.dump(lgb, OUT / "pe_lightgbm.joblib")
    print("LGBM:", json.dumps(results["lightgbm"]), flush=True)

    print("training RandomForest (subsampled)...", flush=True)
    t = time.time()
    n = min(250_000, len(Xtr))
    idx = np.random.RandomState(0).choice(len(Xtr), n, replace=False)
    rf = RandomForestClassifier(n_estimators=200, max_depth=32, n_jobs=-1,
                                max_features="sqrt", min_samples_leaf=2, random_state=0)
    rf.fit(Xtr[idx], ytr[idx])
    rf_s = rf.predict_proba(Xte)[:, 1]
    results["randomforest"] = evaluate(yte, rf_s)
    results["randomforest"]["train_s"] = round(time.time() - t, 1)
    results["randomforest"]["train_subsample"] = n
    joblib.dump(rf, OUT / "pe_randomforest.joblib")
    print("RF:", json.dumps(results["randomforest"]), flush=True)

    (OUT / "pe_metrics.json").write_text(json.dumps(results, indent=2))
    print(f"\nTOTAL {time.time()-t0:.0f}s. Metrics -> models/pe_metrics.json", flush=True)


if __name__ == "__main__":
    main()
