"""Run static analysis over a folder; report speed and YARA hits (false positives on benign data)."""
import collections, json, os, sys, time
import numpy as np
from secbox.static import analyzer

folder = sys.argv[1]
files = sorted(os.listdir(folder))
times, yara_t, hits, ok = [], [], collections.Counter(), 0
files_with_hit = 0
for f in files:
    data = open(os.path.join(folder, f), 'rb').read()
    t = time.perf_counter(); rep, vec = analyzer.analyze_bytes(data, f, run_yara=False); t1 = time.perf_counter()
    from secbox.static import yara_scan
    y = yara_scan.scan(data); t2 = time.perf_counter()
    times.append(t1 - t); yara_t.append(t2 - t1)
    ok += vec is not None and not np.isnan(vec).any()
    if y: files_with_hit += 1
    for h in y: hits[(h['source'], h['rule'], h['severity'])] += 1
print(json.dumps({
  "files": len(files), "vectors_ok": int(ok),
  "feature_ms": {"median": round(np.median(times)*1000, 1), "p95": round(np.percentile(times, 95)*1000, 1), "max": round(max(times)*1000, 1)},
  "yara_ms": {"median": round(np.median(yara_t)*1000, 1), "p95": round(np.percentile(yara_t, 95)*1000, 1)},
  "files_with_any_yara_hit": files_with_hit, "yara_fp_rate": round(files_with_hit/len(files), 4),
  "top_hits": [[*k, n] for k, n in hits.most_common(15)]}, indent=1))
