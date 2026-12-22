"""Download SecBox's trained models from the GitHub Release into models/.

    python scripts/download_models.py           # download what's missing
    python scripts/download_models.py --check   # only verify what's installed
    python scripts/download_models.py --force   # re-download everything

Model files are Python pickles (joblib / torch), and loading a pickle can run
arbitrary code. So every file is checked against a SHA-256 pinned in THIS script
(which you got from the repository), and a file that doesn't match is deleted
and never loaded. Only the Python standard library is used.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
import tempfile
import urllib.request
from pathlib import Path

REPO = "PRNV0612/SecBox"
TAG = "models-v1.0.0"
BASE = f"https://github.com/{REPO}/releases/download/{TAG}/"
MODELS = Path(__file__).resolve().parents[1] / "models"

# file name -> (sha256, size in bytes, what it is)
FILES = {
    "pe_lightgbm.joblib": (
        "680ab7b093b959ea9e6eac76952a7a774d6e1230ccc831bb89d086e6c9f8dd00", 8833029,
        "Windows PE classifier (LightGBM, EMBER features)"),
    "pe_lightgbm_hardened.joblib": (
        "8a12e609c0c95eec91e0ba0e822aab3b6b0d6e575b0b6869a7b298124b2c5cda", 8846629,
        "PE classifier after adversarial training (used by the robustness study)"),
    "elf_randomforest.joblib": (
        "a4bbeac03dcedd2807cb0628a45a313d4f6787447ae257cf26dc57b91d99b274", 5250825,
        "Linux ELF classifier (RandomForest, x86-64)"),
    "dynamic_lightgbm.joblib": (
        "5a89cb0f817f1795b7e0c8b61fab2ca37e575bb1188244391eab73bc3dfd094d", 255333,
        "Sandbox behaviour classifier (LightGBM)"),
    "dynamic_bilstm.pt": (
        "0ba079347f468f3f6bf02d22ca9bd47b12f8b41b86d8b10248abc19babb21d47", 257281,
        "Sandbox syscall-sequence model (BiLSTM, used in the evaluation)"),
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def installed_ok(name: str) -> bool:
    p = MODELS / name
    return p.exists() and sha256(p) == FILES[name][0]


def download(name: str) -> None:
    want, size, _ = FILES[name]
    url = BASE + name
    MODELS.mkdir(exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=MODELS, prefix=f".{name}.", suffix=".part")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "secbox-model-downloader"})
        with urllib.request.urlopen(req, timeout=60) as r, os.fdopen(fd, "wb") as out:
            got = 0
            while chunk := r.read(1 << 20):
                got += len(chunk)
                if got > size * 2:
                    raise RuntimeError("download is much larger than expected")
                out.write(chunk)
        digest = sha256(Path(tmp))
        if digest != want:
            raise RuntimeError(f"checksum mismatch (expected {want[:16]}…, got {digest[:16]}…). "
                               "The file was deleted and not installed.")
        os.replace(tmp, MODELS / name)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="only verify installed models")
    ap.add_argument("--force", action="store_true", help="re-download even if present")
    args = ap.parse_args(argv)

    failed = 0
    for name, (_, size, what) in FILES.items():
        if args.check:
            ok = installed_ok(name)
            print(f"  {'OK     ' if ok else 'MISSING'} {name:30s} {what}")
            failed += not ok
            continue
        if installed_ok(name) and not args.force:
            print(f"  present  {name}")
            continue
        print(f"  get      {name} ({size / 1e6:.1f} MB) … ", end="", flush=True)
        try:
            download(name)
            print("verified")
        except Exception as e:  # noqa: BLE001 - report every failure, keep going
            print(f"FAILED: {e}")
            failed += 1
    if failed:
        print(f"\n{failed} model file(s) {'missing or wrong' if args.check else 'failed'}. "
              f"Release: https://github.com/{REPO}/releases/tag/{TAG}", file=sys.stderr)
        return 1
    print("\nAll models verified." if args.check else "\nModels ready in models/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
