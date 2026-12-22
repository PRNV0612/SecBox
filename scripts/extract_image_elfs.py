"""Collect benign ELF binaries from well-known public container images.

For each image: pull it, create (never start) a container, stream `podman export`
as a tar, and keep every regular file that starts with the ELF magic. Files are
de-duplicated by SHA-256 across all images. Nothing is executed.

Image choice covers languages/toolchains that matter for modern Linux malware
detection: glibc C (debian/ubuntu), musl C (alpine/busybox), Go static binaries
(caddy/traefik/prometheus), C servers (nginx/redis/postgres/httpd/haproxy) and
interpreters (python/node).
"""
import hashlib
import json
import subprocess
import sys
import tarfile
from pathlib import Path

IMAGES = [
    "docker.io/library/debian:bookworm-slim",
    "docker.io/library/ubuntu:24.04",
    "docker.io/library/alpine:3.20",
    "docker.io/library/busybox:1.36",
    "docker.io/library/python:3.12-slim",
    "docker.io/library/node:22-slim",
    "docker.io/library/nginx:1.27",
    "docker.io/library/redis:7.4",
    "docker.io/library/postgres:16",
    "docker.io/library/httpd:2.4",
    "docker.io/library/haproxy:3.0",
    "docker.io/library/caddy:2.8",
    "docker.io/library/traefik:v3.1",
    "docker.io/prom/prometheus:v2.54.1",
]
MAX_BYTES = 64 * 1024 * 1024  # skip giant files


def harvest(image: str, out: Path, seen: set, manifest: list) -> int:
    subprocess.run(["podman", "pull", "-q", image], check=True, stdout=subprocess.DEVNULL)
    cid = subprocess.run(["podman", "create", image, "/bin/true"], check=True,
                         capture_output=True, text=True).stdout.strip()
    tag = image.split("/")[-1].replace(":", "_")
    n = 0
    try:
        proc = subprocess.Popen(["podman", "export", cid], stdout=subprocess.PIPE)
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            for m in tf:
                if not m.isfile() or m.size < 64 or m.size > MAX_BYTES:
                    continue
                data = tf.extractfile(m).read()
                if data[:4] != b"\x7fELF":
                    continue
                h = hashlib.sha256(data).hexdigest()
                if h in seen:
                    continue
                seen.add(h)
                (out / h).write_bytes(data)
                manifest.append({"sha256": h, "image": image, "path": "/" + m.name,
                                 "size": m.size, "label": 0})
                n += 1
        proc.wait()
    finally:
        subprocess.run(["podman", "rm", "-f", cid], stdout=subprocess.DEVNULL)
    print(f"{tag}: {n} new ELFs", flush=True)
    return n


def main(dest: str) -> None:
    out = Path(dest) / "bin"
    out.mkdir(parents=True, exist_ok=True)
    seen, manifest = set(), []
    for img in IMAGES:
        try:
            harvest(img, out, seen, manifest)
        except subprocess.CalledProcessError as e:
            print(f"{img}: failed ({e})", flush=True)
    (Path(dest) / "manifest.json").write_text(json.dumps(manifest, indent=1))
    print(f"total unique benign ELFs: {len(manifest)}")


if __name__ == "__main__":
    main(sys.argv[1])
