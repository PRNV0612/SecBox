"""Performance benchmark: sandbox startup, memory and CPU.

Measures, inside secbox-vm, for each runtime (crun = hardened container,
runsc = gVisor):
  - startup time: wall time to run a trivial container (container spin-up)
  - memory: peak RSS of the sandbox for a fixed workload
  - cpu/analysis speed: wall time to run a representative analysis workload

Also times the static-analysis pipeline (host side) per file. Results go to
models/benchmark.json for the evaluation write-up.
"""
import json
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

VM = "secbox-vm"
IMG = "localhost/secbox-runner:latest"
RUNTIMES = {"crun": "crun", "gvisor": "/usr/local/bin/runsc"}
WORKLOAD = "sh -c 'for i in $(seq 1 3); do ls -R / >/dev/null 2>&1; done'"


def ssh(script):
    return subprocess.run(["podman", "machine", "ssh", VM, "--", script],
                          capture_output=True, text=True)


def time_runtime(rt_path, n=5):
    """Average startup (trivial) and workload wall time, plus peak memory."""
    flags = f"--runtime={rt_path} --security-opt label=disable --network=none --read-only --tmpfs /tmp"
    if "runsc" in rt_path:
        flags += " --runtime-flag=overlay2=root:self"
    starts, works = [], []
    for _ in range(n):
        r = ssh(f"s=$(date +%s.%N); sudo podman run --rm {flags} {IMG} true; "
                f"e=$(date +%s.%N); echo $(python3 -c \"print($e-$s)\")")
        try:
            starts.append(float(r.stdout.strip().splitlines()[-1]))
        except (ValueError, IndexError):
            pass
    for _ in range(n):
        r = ssh(f"s=$(date +%s.%N); sudo podman run --rm {flags} {IMG} {WORKLOAD}; "
                f"e=$(date +%s.%N); echo $(python3 -c \"print($e-$s)\")")
        try:
            works.append(float(r.stdout.strip().splitlines()[-1]))
        except (ValueError, IndexError):
            pass
    # memory footprint of the sandbox: start a long-lived container and sample
    # `podman stats` (this includes the gVisor sentry's own memory, the honest
    # per-sandbox cost that a shared-kernel container does not pay).
    cid = ssh(f"sudo podman run -d {flags} {IMG} sleep 20").stdout.strip().splitlines()[-1][:12]
    mems = []
    for _ in range(3):
        r = ssh(f"sudo podman stats --no-stream --format '{{{{.MemUsage}}}}' {cid}")
        line = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
        m = re.match(r"\s*([\d.]+)\s*([A-Za-z]+)", line.split("/")[0])  # "10.68MB"
        if m:
            scale = {"B": 1e-6, "kB": 1e-3, "KB": 1e-3, "MB": 1.0, "MiB": 1.048576,
                     "GB": 1000.0, "GiB": 1073.74}.get(m.group(2), 1.0)
            mems.append(float(m.group(1)) * scale)
    ssh(f"sudo podman rm -f {cid} >/dev/null 2>&1")
    avg = lambda x: round(sum(x) / len(x), 3) if x else None
    mn = lambda x: round(min(x), 3) if x else None
    return {"startup_s_avg": avg(starts), "startup_s_min": mn(starts),
            "workload_s_avg": avg(works), "peak_memory_mb": round(max(mems), 1) if mems else None,
            "runs": n}


def time_static():
    """Static feature-extraction throughput on host (no VM)."""
    import glob
    from secbox.static import analyzer
    res = {}
    for kind, pat in [("pe", "data/pe-test/*.exe"), ("elf", "data/labeled-elfs/benignware/*")]:
        files = sorted(glob.glob(pat))[:100]
        if not files:
            continue
        t = time.perf_counter()
        for f in files:
            analyzer.analyze_file(f, run_yara=True)
        dt = time.perf_counter() - t
        res[kind] = {"files": len(files), "total_s": round(dt, 2),
                     "ms_per_file": round(dt / len(files) * 1000, 1)}
    return res


def main():
    out = {"sandbox": {}, "static": {}}
    for name, path in RUNTIMES.items():
        print(f"benchmarking {name}...", flush=True)
        out["sandbox"][name] = time_runtime(path, n=8)
        print(name, out["sandbox"][name], flush=True)
    out["static"] = time_static()
    print("static", out["static"], flush=True)
    Path("models").mkdir(exist_ok=True)
    Path("models/benchmark.json").write_text(json.dumps(out, indent=2))
    print("-> models/benchmark.json", flush=True)


if __name__ == "__main__":
    main()
