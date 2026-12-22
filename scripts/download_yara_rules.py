"""Download and compile the YARA-Forge "core" rule pack into rules/.

    python scripts/download_yara_rules.py                 # latest release
    python scripts/download_yara_rules.py --tag 20261220  # a specific release

YARA-Forge (github.com/YARAHQ/yara-forge) publishes a curated, de-duplicated set
of public YARA rules every week. SecBox uses the "core" set (high-accuracy rules,
~5,000). The rule text is compiled here, on your machine, into
rules/yara-forge-core.compiled, which is what SecBox loads. SecBox's own rules in
rules/secbox.yar are always loaded as well.
"""
from __future__ import annotations

import argparse
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "rules"
MEMBER = "packages/core/yara-rules-core.yar"


def url_for(tag: str | None) -> str:
    base = "https://github.com/YARAHQ/yara-forge/releases"
    return (f"{base}/download/{tag}/yara-forge-rules-core.zip" if tag
            else f"{base}/latest/download/yara-forge-rules-core.zip")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Download and compile the YARA-Forge core rules")
    ap.add_argument("--tag", help="YARA-Forge release tag, e.g. 20261220 (default: latest)")
    args = ap.parse_args(argv)
    try:
        import yara
    except ImportError:
        print("yara-python is not installed: pip install -r requirements.txt first", file=sys.stderr)
        return 1

    url = url_for(args.tag)
    print(f"downloading {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "secbox-rule-downloader"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read(64 * 1024 * 1024)  # the core pack is ~2 MB zipped; refuse anything huge

    # extract only the one rules file we need (no arbitrary paths from the archive)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        source = z.read(MEMBER)
    dest = ROOT / "yara-forge" / MEMBER
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(source)

    print("compiling … ", end="", flush=True)
    rules = yara.compile(filepath=str(dest))
    rules.save(str(ROOT / "yara-forge-core.compiled"))
    count = sum(1 for _ in rules)
    print(f"{count} rules -> rules/yara-forge-core.compiled")
    return 0


if __name__ == "__main__":
    sys.exit(main())
