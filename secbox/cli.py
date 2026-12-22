"""SecBox command line.

    python -m secbox.cli static <file> [--no-yara] [--out report.json]
"""
from __future__ import annotations

import argparse
import json
import sys

import numpy as np

from .static import analyzer


def _json_default(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, bytes):
        return o.decode("latin-1")
    return str(o)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="secbox")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("static", help="static analysis of a PE/ELF file")
    s.add_argument("file")
    s.add_argument("--no-yara", action="store_true")
    s.add_argument("--out")

    sc = sub.add_parser("scan", help="full analysis + ML verdict (add --detonate for ELF dynamic)")
    sc.add_argument("file")
    sc.add_argument("--detonate", action="store_true", help="run ELF in the gVisor sandbox")
    sc.add_argument("--timeout", type=int, default=40)
    sc.add_argument("--out")
    args = ap.parse_args(argv)

    if args.cmd == "static":
        report, _ = analyzer.analyze_file(args.file, run_yara=not args.no_yara)
    elif args.cmd == "scan":
        from .verdict import analyze_file
        report = analyze_file(args.file, detonate=args.detonate, timeout_s=args.timeout)
        v = report["verdict"]
        print(f"# {report['file']['name']}: {v['label'].upper()} "
              f"(score {v['score']}) {v['reasons'][:5]}", file=sys.stderr)
    text = json.dumps(report, indent=2, default=_json_default)
    if getattr(args, "out", None):
        open(args.out, "w").write(text)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
