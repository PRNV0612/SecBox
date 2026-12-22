"""Extract SecBox ELF static features from labelled directories into a parquet.

Usage: build_elf_dataset.py <out.parquet> <label>:<dir> [<label>:<dir> ...]
  e.g. build_elf_dataset.py data/elf/elf.parquet 0:data/labeled-elfs/benignware \
                            0:data/image-elfs/bin 1:data/labeled-elfs-malware/malware

Reads each file's bytes and runs the static extractor (LIEF/Capstone). Files are
never executed. Designed so malware dirs can be deleted right after.
"""
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secbox.static import elf_features as ef


def iter_files(d):
    for root, _, files in os.walk(d):
        for f in files:
            p = os.path.join(root, f)
            if os.path.isfile(p) and os.path.getsize(p) > 52:
                yield p


def extract_one(args):
    path, label = args
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        if data[:4] != b"\x7fELF":
            return None
        v, raw = ef.extract(data)
        if not raw.get("parsed"):
            return None
        return v.astype(np.float32), label, os.path.basename(path), raw.get("machine", "")
    except Exception:
        return None


def main():
    out = Path(sys.argv[1])
    out.parent.mkdir(parents=True, exist_ok=True)
    jobs = []
    for spec in sys.argv[2:]:
        label, d = spec.split(":", 1)
        files = list(iter_files(d))
        jobs += [(p, int(label)) for p in files]
        print(f"label {label}: {len(files)} files in {d}", flush=True)
    print(f"extracting {len(jobs)} ELFs...", flush=True)

    t0 = time.time()
    rows, labels, names, machs = [], [], [], []
    with ProcessPoolExecutor(max_workers=os.cpu_count()) as ex:
        for i, r in enumerate(ex.map(extract_one, jobs, chunksize=16), 1):
            if r is not None:
                rows.append(r[0]); labels.append(r[1]); names.append(r[2]); machs.append(r[3])
            if i % 1000 == 0:
                print(f"  {i}/{len(jobs)} ({i/(time.time()-t0):.0f}/s)", flush=True)

    X = np.vstack(rows)
    df = pd.DataFrame(X, columns=[f"f{i}" for i in range(ef.DIM)])
    df["label"] = labels; df["name"] = names; df["machine"] = machs
    df.to_parquet(out, index=False)
    print(f"saved {len(df)} rows -> {out} in {time.time()-t0:.0f}s", flush=True)
    print("label counts:", df["label"].value_counts().to_dict(), flush=True)
    print("machines:", df["machine"].value_counts().to_dict(), flush=True)


if __name__ == "__main__":
    main()
