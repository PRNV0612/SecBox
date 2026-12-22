"""Train and evaluate the ELF malware classifier (LightGBM + RandomForest).

Benign = compiled benignware (Labeled-Elfs) + container-image binaries; malware =
Labeled-Elfs families (Mirai, BASHLITE, lightaidra, pnscan…), features extracted
statically. Restricted to x86-64, the only architecture with both classes, so
the model can't learn "architecture == label".

Evaluation: leave-one-family-out (LOFO). There are only a handful of malware
families, so a random or group split tests on one or two families at best. Each
fold holds out ONE malware family entirely plus a disjoint fifth of the benign
programs, trains on the rest, and scores the held-out files. Pooled over the
folds, every file is scored exactly once by a model that never saw its family
or program: "can it catch a family it has never seen?"

Early stopping uses a stratified validation slice drawn inside each training
set (both classes always present) and watches log-loss. It only picks the number
of trees; the held-out fold is never touched. (An earlier version split
validation by group, which with 5 families produced an all-malware validation
set, and stopped on AUC, which saturates at 1.0 after one tree. Together these
shipped a 1-tree model.)

The shipped model is trained on all x86-64 data the same way. Its false-positive
rate on ARM/AArch64 benign binaries (never trained on) is reported separately.
"""
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier, early_stopping, log_evaluation
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold, StratifiedShuffleSplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secbox.ml.metrics import detection_at_fpr, evaluate  # noqa: E402

OUT = Path("models"); OUT.mkdir(exist_ok=True)
N_BENIGN_FOLDS = 5


def group_key(name: str, label: int) -> str:
    """Program (benign) or malware family, so variants never straddle train/test."""
    parts = name.split("__")
    if len(parts) >= 10:
        return f"{'mal' if label else 'ben'}:{parts[-2]}"  # package/family token
    return f"{'mal' if label else 'ben'}:{name[:16]}"       # sha-named image binary


def make_lgbm():
    return LGBMClassifier(n_estimators=800, learning_rate=0.05, num_leaves=64,
                          subsample=0.8, subsample_freq=1, colsample_bytree=0.8,
                          reg_lambda=1.0, min_child_samples=10, class_weight="balanced",
                          n_jobs=-1, random_state=0, verbose=-1)


def make_rf():
    return RandomForestClassifier(n_estimators=300, max_features="sqrt", min_samples_leaf=2,
                                  class_weight="balanced", n_jobs=-1, random_state=0)


def fit_lgbm(X, y):
    """Fit with early stopping on a stratified 10% slice (both classes guaranteed)."""
    tri, vai = next(StratifiedShuffleSplit(n_splits=1, test_size=0.1, random_state=0).split(X, y))
    m = make_lgbm()
    # Stop on log-loss, not AUC: AUC saturates at 1.0 after one tree on known
    # families and would freeze the model at a single tree.
    m.fit(X[tri], y[tri], eval_set=[(X[vai], y[vai])], eval_metric="binary_logloss",
          callbacks=[early_stopping(50, first_metric_only=True, verbose=False), log_evaluation(0)])
    return m


def main():
    df = pd.read_parquet(sys.argv[1] if len(sys.argv) > 1 else "data/elf/elf.parquet")
    feat = [c for c in df.columns if c.startswith("f") and c[1:].isdigit()]
    other_arch = df[(df["machine"] != "X86_64") & (df["label"] == 0)].reset_index(drop=True)
    df = df[df["machine"] == "X86_64"].reset_index(drop=True)
    X = np.nan_to_num(df[feat].to_numpy(np.float32))
    y = df["label"].to_numpy(int)
    groups = np.array([group_key(n, l) for n, l in zip(df["name"], y)])
    families = sorted({g for g in groups if g.startswith("mal:")})
    print(f"x86-64: {len(df)} ELFs ({int(y.sum())} malware in {len(families)} families, "
          f"{len(set(groups)) - len(families)} benign programs)", flush=True)

    # benign programs -> 5 disjoint folds; fold k is paired with malware family k
    ben_idx = np.where(y == 0)[0]
    ben_fold = np.empty(len(df), dtype=int)
    for k, (_, te) in enumerate(GroupKFold(n_splits=N_BENIGN_FOLDS).split(ben_idx, groups=groups[ben_idx])):
        ben_fold[ben_idx[te]] = k

    oof = {"lightgbm": np.full(len(df), np.nan), "randomforest": np.full(len(df), np.nan)}
    per_family, trees = {}, []
    t0 = time.time()
    for k, fam in enumerate(families):
        test = (groups == fam) | ((y == 0) & (ben_fold == k % N_BENIGN_FOLDS))
        tr = ~test
        lgb = fit_lgbm(X[tr], y[tr])
        trees.append(int(lgb.best_iteration_ or lgb.n_estimators))
        oof["lightgbm"][test] = lgb.predict_proba(X[test])[:, 1]
        rf = make_rf().fit(X[tr], y[tr])
        oof["randomforest"][test] = rf.predict_proba(X[test])[:, 1]
        fam_mask = groups == fam
        per_family[fam.removeprefix("mal:")] = {
            "n": int(fam_mask.sum()),
            "lightgbm_detected_at_0.5": round(float((oof["lightgbm"][fam_mask] >= 0.5).mean()), 4),
            "randomforest_detected_at_0.5": round(float((oof["randomforest"][fam_mask] >= 0.5).mean()), 4),
            "lightgbm_trees": trees[-1],
        }
        print(f"  fold {k}: held out {fam:24s} n={fam_mask.sum():4d}  "
              f"LGBM det={per_family[fam.removeprefix('mal:')]['lightgbm_detected_at_0.5']:.3f}  "
              f"trees={trees[-1]}", flush=True)
    # benign programs not paired with any family fold (if > families) were never scored
    scored = ~np.isnan(oof["lightgbm"])

    results = {"evaluation": "leave-one-malware-family-out, pooled out-of-fold scores",
               "n_scored": int(scored.sum()), "n_malware_families": len(families),
               "per_family": per_family}
    for name, s in oof.items():
        r = evaluate(y[scored], s[scored])
        _, thr = detection_at_fpr(y[scored], s[scored], 0.01)
        r["threshold_at_1pct_fpr"] = round(thr, 4)
        results[name] = r
        print(f"{name:13s} LOFO pooled: {json.dumps(r)}", flush=True)
    results["lofo_seconds"] = round(time.time() - t0, 1)

    # final model on all x86-64 data
    final = fit_lgbm(X, y)
    joblib.dump(final, OUT / "elf_lightgbm.joblib")
    joblib.dump(make_rf().fit(X, y), OUT / "elf_randomforest.joblib")
    results["final_model"] = {"trees": int(final.best_iteration_ or final.n_estimators),
                              "n_train": len(df)}

    # false positives on benign binaries of other architectures (never trained on)
    if len(other_arch):
        Xo = np.nan_to_num(other_arch[feat].to_numpy(np.float32))
        so = final.predict_proba(Xo)[:, 1]
        results["other_arch_benign"] = {
            "n": len(other_arch),
            "architectures": other_arch["machine"].value_counts().to_dict(),
            "false_positive_rate_at_0.5": round(float((so >= 0.5).mean()), 4),
            "median_score": round(float(np.median(so)), 4),
        }
        print("other-arch benign:", json.dumps(results["other_arch_benign"]), flush=True)

    (OUT / "elf_metrics.json").write_text(json.dumps(results, indent=2))
    print(f"final model: {results['final_model']['trees']} trees -> models/elf_lightgbm.joblib", flush=True)


if __name__ == "__main__":
    main()
