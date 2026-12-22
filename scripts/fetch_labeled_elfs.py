"""Fetch a stratified benign-only subset of nimrodpar/Labeled-Elfs.

Only paths under benignware/ are ever checked out, and the clone uses
--filter=blob:none, so blobs from malware/ and hackware/ are never downloaded.

Stratification: for every (package, program) pair we take up to PER_PROGRAM
variants, round-robin across (arch, compiler family, obfuscation) strata so each
program is seen under gcc / clang / obfuscator-llvm / ARM and O0..Os where
available. This keeps the compiler/obfuscation variety (which teaches the model
that build flags don't change a verdict) without 10x near-duplicates.
"""
import os
import random
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

REPO = "https://github.com/nimrodpar/Labeled-Elfs"
PER_PROGRAM = 18
SEED = 1337


def parse(path: str) -> dict:
    parts = path.split("/", 1)[1].split("__")
    return {
        "path": path,
        "arch": parts[0],
        "family": parts[4].split("-")[0],  # gcc / clang / llvm(-obfuscator) / arm
        "opt": parts[5],
        "obf": parts[6] if len(parts) >= 10 else "no-obf",
        "package": parts[-2],
        "program": parts[-1],
    }


def select(paths: list[str]) -> list[str]:
    rng = random.Random(SEED)
    by_prog = defaultdict(list)
    for p in paths:
        r = parse(p)
        by_prog[(r["package"], r["program"])].append(r)
    chosen = []
    for _, rows in sorted(by_prog.items()):
        strata = defaultdict(list)
        for r in rows:
            strata[(r["arch"], r["family"], r["obf"])].append(r)
        for s in strata.values():
            rng.shuffle(s)
        keys = sorted(strata)
        rng.shuffle(keys)
        picked = []
        while len(picked) < PER_PROGRAM and any(strata[k] for k in keys):
            for k in keys:
                if strata[k] and len(picked) < PER_PROGRAM:
                    picked.append(strata[k].pop())
        chosen += [r["path"] for r in picked]
    return chosen


def main(list_file: str, dest: str) -> None:
    paths = [l.strip() for l in open(list_file) if l.strip().startswith("benignware/")]
    chosen = select(paths)
    assert all(p.startswith("benignware/") for p in chosen)
    dest_p = Path(dest).resolve()
    if not (dest_p / ".git").exists():
        subprocess.run(["git", "clone", "--filter=blob:none", "--no-checkout",
                        "--depth", "1", REPO, str(dest_p)], check=True)
    spec = dest_p / ".git" / "secbox-selection.txt"
    spec.write_text("\n".join(chosen) + "\n")
    env = {**os.environ, "GIT_LITERAL_PATHSPECS": "1"}
    subprocess.run(["git", "-C", str(dest_p), "checkout", "HEAD",
                    f"--pathspec-from-file={spec}"], check=True, env=env)
    print(f"checked out {len(chosen)} benign ELFs into {dest_p}/benignware")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
