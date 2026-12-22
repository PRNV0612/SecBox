"""Detonate every behaviour variant in the sandbox and save a dynamic dataset.

Output:
  data/dynamic/dynamic_features.parquet   one row per run: 419 features + label + family + name
  data/dynamic/reports.jsonl              per-run behaviour report (for inspection / eval)

Runs are parallelised (several containers at once in the VM). Each uses an
isolated per-run work dir, so they don't interfere. Progress is saved
incrementally, so the job can be interrupted and resumed.
"""
import gzip
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secbox.dynamic import scenarios as sc
from secbox.dynamic.analyze import DIM, feature_names
from secbox.dynamic.runner import Sandbox

OUT = Path("data/dynamic")
OUT.mkdir(parents=True, exist_ok=True)
PARQUET = OUT / "dynamic_features.parquet"
REPORTS = OUT / "reports.jsonl"
SEQS = OUT / "sequences.jsonl"  # raw syscall-name sequences for the BiLSTM


def run_one(sb, s, timeout):
    t0 = time.time()
    try:
        r = sb.run_command(["bash", "-c", s.full_script()], timeout_s=timeout,
                           network=s.network, stage_docs=True)
        return s, r, None
    except Exception as e:  # keep going on a single failed detonation
        return s, None, f"{type(e).__name__}: {e}"


def main():
    per_family = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    workers = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    timeout = 45
    variants = sc.gen_variants(per_family=per_family)

    done_names = set()
    if PARQUET.exists():
        done_names = set(pd.read_parquet(PARQUET, columns=["name"])["name"])
    todo = [v for v in variants if v.name not in done_names]
    print(f"{len(variants)} variants, {len(done_names)} already done, {len(todo)} to run, "
          f"{workers} workers", flush=True)

    sb = Sandbox()
    sb.ensure_docs_template()
    cols = feature_names()
    rows, t_start, n_err = [], time.time(), 0

    def flush(rows):
        if not rows:
            return
        df = pd.DataFrame([r[0] for r in rows], columns=cols)
        meta = pd.DataFrame([r[1] for r in rows])
        df = pd.concat([df, meta], axis=1)
        if PARQUET.exists():
            df = pd.concat([pd.read_parquet(PARQUET), df], ignore_index=True)
        df.to_parquet(PARQUET, index=False)

    with ThreadPoolExecutor(max_workers=workers) as ex, \
            gzip.open(str(REPORTS) + ".gz", "at") as rep, \
            gzip.open(str(SEQS) + ".gz", "at") as seqf:
        futs = [ex.submit(run_one, sb, s, timeout) for s in todo]
        for i, fut in enumerate(as_completed(futs), 1):
            s, r, err = fut.result()
            if err or r is None:
                n_err += 1
                print(f"[{i}/{len(todo)}] ERROR {s.name}: {err}", flush=True)
                continue
            rows.append((r.vector, {"name": s.name, "label": s.label, "family": s.family,
                                    "syscalls": r.report["syscalls_total"],
                                    "behaviours": ";".join(b["behaviour"] for b in r.behaviours),
                                    "timed_out": r.timed_out}))
            rep.write(json.dumps({"name": s.name, "label": s.label, "family": s.family,
                                  "report": r.report}) + "\n")
            seqf.write(json.dumps({"name": s.name, "label": s.label, "family": s.family,
                                   "seq": r.syscall_seq}) + "\n")
            if i % 10 == 0 or i == len(todo):
                rate = i / (time.time() - t_start)
                eta = (len(todo) - i) / rate if rate else 0
                print(f"[{i}/{len(todo)}] {s.name:16} {s.label:9} "
                      f"sys={r.report['syscalls_total']:6} | {rate*60:.1f}/min ETA {eta/60:.1f}m",
                      flush=True)
            if len(rows) >= 25:
                flush(rows); rows = []
        flush(rows)

    total = len(pd.read_parquet(PARQUET)) if PARQUET.exists() else 0
    print(f"DONE: {total} rows saved to {PARQUET}, {n_err} errors, "
          f"{(time.time()-t_start)/60:.1f} min", flush=True)


if __name__ == "__main__":
    main()
