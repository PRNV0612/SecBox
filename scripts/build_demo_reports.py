"""Generate the reports shown in the website's live demo.

Runs each sample through the exact pipeline the web UI uses
(secbox.web.app.analyze) and writes the JSON reports into web/src/demo/reports/.
Only reports are written; no sample bytes are copied into the website.

    python scripts/build_demo_reports.py

Sources (none of them is malware):
  * t64.exe          - the Windows console launcher shipped with Python's pip/distlib
  * md5sum           - GNU coreutils 8.30, x86-64 (from the Labeled-Elfs benignware set)
  * pinentry-curses  - GnuPG's PIN prompt, arm64 (from a Debian container image)
  * miner-config-test.txt - a plain-text fixture with miner-style config strings,
                       documentation-only IPs and example.com domains (tests/fixtures/demo)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from secbox.web.app import analyze  # noqa: E402

OUT = ROOT / "web" / "src" / "demo" / "reports"

SAMPLES = [
    ("windows-pe", "t64.exe",
     ROOT / "data/pe-test/t64.exe"),
    ("linux-x64", "md5sum",
     ROOT / "data/labeled-elfs/benignware/"
            "x86__64__lsb__unix-system-v__clang-3.8.0__O0__no-obf__unstripped__coreutils-8.30__md5sum"),
    ("linux-arm64", "pinentry-curses",
     ROOT / "data/image-elfs/bin/0a7e9f8533e83a1c0e404690a3f2d9b66c37b78c7bcd2e756283c9669dc23619"),
    ("miner-config", "miner-config-test.txt",
     ROOT / "tests/fixtures/demo/miner-config-test.txt"),
]


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    missing = [str(p) for _, _, p in SAMPLES if not p.exists()]
    if missing:
        print("missing sample files:\n  " + "\n  ".join(missing), file=sys.stderr)
        return 1
    for sid, name, path in SAMPLES:
        report = analyze(path.read_bytes(), name)
        (OUT / f"{sid}.json").write_text(json.dumps(report, indent=1) + "\n")
        v = report["verdict"]
        print(f"{sid:14s} {report['file']['type']:8s} {v['label']:10s} score={v['score']:.3f} "
              f"yara={len(report.get('yara', []))} caveats={len(report['caveats'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
