"""Train the dynamic (behaviour) model two ways and compare:

  1. LightGBM + RandomForest on the 419-dim behaviour feature vector.
  2. A BiLSTM over the raw syscall-name sequence.

Evaluation:
  * a stratified held-out split (test on unseen variants), and
  * leave-one-malicious-family-out (LOFO): train with one malware family entirely
    removed, test detection on that unseen family. This measures generalisation
    to behaviours the model never saw -- the honest, hard metric.

The 'malware' here is malicious *behaviour* produced by benign tools (see
scenarios.py); this is behaviour detection, not binary classification of real
malware samples.
"""
import gzip
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedShuffleSplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secbox.dynamic.analyze import VOCAB, feature_names
from secbox.ml.metrics import evaluate

OUT = Path("models"); OUT.mkdir(exist_ok=True)
DYN = Path("data/dynamic")
MAL_FAMILIES = ["ransomware", "c2", "persistence", "miner", "evasion", "recon"]


# ----------------------------------------------------------------- GBT
def train_gbt(df, feat):
    X = np.nan_to_num(df[feat].to_numpy(np.float32))
    y = (df["label"] == "malicious").astype(int).to_numpy()
    sss = StratifiedShuffleSplit(1, test_size=0.25, random_state=0)
    tr, te = next(sss.split(X, y))
    res = {}
    lgb = LGBMClassifier(n_estimators=400, learning_rate=0.05, num_leaves=64,
                         subsample=0.8, colsample_bytree=0.8, reg_lambda=1.0, n_jobs=-1, random_state=0)
    lgb.fit(X[tr], y[tr])
    res["lightgbm"] = evaluate(y[te], lgb.predict_proba(X[te])[:, 1])
    joblib.dump(lgb, OUT / "dynamic_lightgbm.joblib")
    rf = RandomForestClassifier(300, n_jobs=-1, class_weight="balanced", random_state=0)
    rf.fit(X[tr], y[tr])
    res["randomforest"] = evaluate(y[te], rf.predict_proba(X[te])[:, 1])
    joblib.dump(rf, OUT / "dynamic_randomforest.joblib")
    return res


def lofo_gbt(df, feat):
    """Leave-one-malicious-family-out: can the model flag an unseen attack family?"""
    X = np.nan_to_num(df[feat].to_numpy(np.float32))
    y = (df["label"] == "malicious").astype(int).to_numpy()
    fam = df["family"].to_numpy()
    out = {}
    for held in MAL_FAMILIES:
        test_mask = (fam == held) | (df["label"] == "benign").to_numpy()
        # train on everything that is NOT the held family (incl. benign) ...
        train_mask = fam != held
        # ... but keep benign out of test-only duplication: split benign 50/50
        rng = np.random.RandomState(0)
        ben_idx = np.where((df["label"] == "benign").to_numpy())[0]
        ben_test = set(rng.choice(ben_idx, len(ben_idx) // 2, replace=False))
        tr = [i for i in range(len(y)) if fam[i] != held and i not in ben_test]
        te = [i for i in range(len(y)) if (fam[i] == held) or (i in ben_test)]
        lgb = LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=64,
                             n_jobs=-1, random_state=0)
        lgb.fit(X[tr], y[tr])
        m = evaluate(y[te], lgb.predict_proba(X[te])[:, 1])
        out[held] = {"recall_on_unseen_family": m["recall"], "roc_auc": m["roc_auc"], "n_test": m["n"]}
    return out


# ----------------------------------------------------------------- BiLSTM
def load_sequences():
    rows = []
    with gzip.open(DYN / "sequences.jsonl.gz", "rt") as f:
        for line in f:
            rows.append(json.loads(line))
    return rows


def train_bilstm(seqs):
    import torch
    import torch.nn as nn
    torch.manual_seed(0)
    vocab = {s: i + 2 for i, s in enumerate(VOCAB)}  # 0=pad, 1=OOV
    L = 512

    def encode(seq):
        ids = [vocab.get(s, 1) for s in seq[:L]]
        return ids + [0] * (L - len(ids))

    X = np.array([encode(r["seq"]) for r in seqs], dtype=np.int64)
    y = np.array([1 if r["label"] == "malicious" else 0 for r in seqs], dtype=np.float32)
    fam = np.array([r["family"] for r in seqs])
    sss = StratifiedShuffleSplit(1, test_size=0.25, random_state=0)
    tr, te = next(sss.split(X, y))

    class Net(nn.Module):
        def __init__(self, vsz):
            super().__init__()
            self.emb = nn.Embedding(vsz, 32, padding_idx=0)
            self.lstm = nn.LSTM(32, 64, batch_first=True, bidirectional=True)
            self.head = nn.Sequential(nn.Dropout(0.3), nn.Linear(128, 64), nn.ReLU(),
                                      nn.Dropout(0.3), nn.Linear(64, 1))

        def forward(self, x):
            e = self.emb(x)
            o, _ = self.lstm(e)
            pooled = o.max(dim=1).values  # max-pool over time
            return self.head(pooled).squeeze(-1)

    dev = "cpu"
    net = Net(len(vocab) + 2).to(dev)
    opt = torch.optim.Adam(net.parameters(), lr=1e-3, weight_decay=1e-5)
    lossf = nn.BCEWithLogitsLoss()
    Xtr = torch.tensor(X[tr]); ytr = torch.tensor(y[tr])
    Xte = torch.tensor(X[te]); yte = y[te]
    bs = 64
    for epoch in range(25):
        net.train(); perm = torch.randperm(len(Xtr))
        for i in range(0, len(Xtr), bs):
            idx = perm[i:i + bs]
            opt.zero_grad()
            loss = lossf(net(Xtr[idx].to(dev)), ytr[idx].to(dev))
            loss.backward(); opt.step()
    net.eval()
    with torch.no_grad():
        scores = torch.sigmoid(net(Xte.to(dev))).cpu().numpy()
    res = evaluate(yte, scores)
    torch.save(net.state_dict(), OUT / "dynamic_bilstm.pt")
    json.dump({"vocab": vocab, "L": L}, open(OUT / "dynamic_bilstm_meta.json", "w"))
    return res


def main():
    # GBT + leave-one-family-out only. The BiLSTM is trained by scripts/train_bilstm.py
    # in a SEPARATE process: mixing LightGBM's OpenMP runtime with PyTorch in one
    # process deadlocks on macOS. train_bilstm.py merges its result into the JSON.
    df = pd.read_parquet(DYN / "dynamic_features.parquet")
    feat = feature_names()
    print(f"{len(df)} runs, {(df['label']=='malicious').mean():.3f} malicious", flush=True)
    results = {"n": len(df)}
    t = time.time(); results["gbt"] = train_gbt(df, feat); print("GBT:", json.dumps(results["gbt"]), flush=True)
    results["gbt_leave_one_family_out"] = lofo_gbt(df, feat)
    print("LOFO:", json.dumps(results["gbt_leave_one_family_out"]), flush=True)
    mpath = OUT / "dynamic_metrics.json"
    if mpath.exists():  # preserve a previously-computed bilstm entry
        try:
            results["bilstm"] = json.loads(mpath.read_text()).get("bilstm")
        except Exception:
            pass
    mpath.write_text(json.dumps(results, indent=2))
    print(f"GBT+LOFO done in {time.time()-t:.0f}s -> {mpath}; now run scripts/train_bilstm.py", flush=True)


if __name__ == "__main__":
    main()
