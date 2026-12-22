"""Train the dynamic BiLSTM over syscall-name sequences, in its OWN process.

Kept separate from scripts/train_dynamic.py because importing LightGBM (OpenMP)
and PyTorch in the same process deadlocks on macOS. Merges its result into
models/dynamic_metrics.json under the "bilstm" key.
"""
import gzip
import json
import os
import sys
import time
from pathlib import Path

os.environ.setdefault("OMP_NUM_THREADS", "4")

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secbox.dynamic.analyze import VOCAB
from secbox.ml.metrics import evaluate

OUT = Path("models")
DYN = Path("data/dynamic")
L = 512


def load():
    rows = [json.loads(l) for l in gzip.open(DYN / "sequences.jsonl.gz", "rt")]
    return rows


def main():
    import torch
    import torch.nn as nn
    from sklearn.model_selection import StratifiedShuffleSplit
    torch.manual_seed(0)
    torch.set_num_threads(4)

    rows = load()
    vocab = {s: i + 2 for i, s in enumerate(VOCAB)}  # 0=pad, 1=OOV

    def enc(seq):
        ids = [vocab.get(s, 1) for s in seq[:L]]
        return ids + [0] * (L - len(ids))

    X = np.array([enc(r["seq"]) for r in rows], dtype=np.int64)
    y = np.array([1 if r["label"] == "malicious" else 0 for r in rows], dtype=np.float32)
    sss = StratifiedShuffleSplit(1, test_size=0.25, random_state=0)
    tr, te = next(sss.split(X, y))
    print(f"{len(rows)} sequences, train {len(tr)}, test {len(te)}", flush=True)

    class Net(nn.Module):
        def __init__(self, vsz):
            super().__init__()
            self.emb = nn.Embedding(vsz, 32, padding_idx=0)
            self.lstm = nn.LSTM(32, 64, batch_first=True, bidirectional=True)
            self.head = nn.Sequential(nn.Dropout(0.3), nn.Linear(128, 64), nn.ReLU(),
                                      nn.Dropout(0.3), nn.Linear(64, 1))

        def forward(self, x):
            o, _ = self.lstm(self.emb(x))
            return self.head(o.max(dim=1).values).squeeze(-1)

    net = Net(len(vocab) + 2)
    opt = torch.optim.Adam(net.parameters(), lr=1e-3, weight_decay=1e-5)
    lossf = nn.BCEWithLogitsLoss()
    Xtr, ytr = torch.tensor(X[tr]), torch.tensor(y[tr])
    Xte = torch.tensor(X[te])
    t = time.time()
    for epoch in range(25):
        net.train(); perm = torch.randperm(len(Xtr))
        tot = 0.0
        for i in range(0, len(Xtr), 64):
            idx = perm[i:i + 64]
            opt.zero_grad()
            loss = lossf(net(Xtr[idx]), ytr[idx])
            loss.backward(); opt.step(); tot += float(loss)
        if epoch % 5 == 0 or epoch == 24:
            print(f"  epoch {epoch} loss {tot:.3f} ({time.time()-t:.0f}s)", flush=True)
    net.eval()
    with torch.no_grad():
        scores = torch.sigmoid(net(Xte)).numpy()
    res = evaluate(y[te], scores)
    res["train_s"] = round(time.time() - t, 1)
    res["epochs"] = 25
    torch.save(net.state_dict(), OUT / "dynamic_bilstm.pt")
    json.dump({"vocab": vocab, "L": L}, open(OUT / "dynamic_bilstm_meta.json", "w"))

    mpath = OUT / "dynamic_metrics.json"
    allm = json.loads(mpath.read_text()) if mpath.exists() else {}
    allm["bilstm"] = res
    mpath.write_text(json.dumps(allm, indent=2))
    print("BiLSTM:", json.dumps(res), flush=True)
    print(f"-> merged into {mpath}", flush=True)


if __name__ == "__main__":
    main()
