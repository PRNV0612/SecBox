"""Format-independent static features shared by the PE and ELF extractors."""
from __future__ import annotations

import hashlib
import math
import re

import numpy as np
import tlsh

# ---------------------------------------------------------------- hashing


def hashes(data: bytes) -> dict:
    """Cryptographic hashes for identity plus TLSH for variant similarity.

    TLSH is a locality-sensitive hash: two polymorphic builds of the same family
    have a small TLSH distance even though every SHA-256 differs.
    """
    t = tlsh.hash(data) if len(data) >= 50 else ""
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "tlsh": t if t and t != "TNULL" else None,
    }


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    p = counts[counts > 0] / len(data)
    return float(-(p * np.log2(p)).sum())


# ------------------------------------------------- EMBER byte histograms


def byte_histogram(data: bytes) -> np.ndarray:
    """EMBER ByteHistogram: 256 normalised byte counts."""
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256).astype(np.float32)
    s = counts.sum()
    return counts / s if s else counts


def _entropy_bin_counts(block: np.ndarray, window: int):
    c = np.bincount(block >> 4, minlength=16)
    p = c.astype(np.float32) / window
    wh = np.where(c)[0]
    H = np.sum(-p[wh] * np.log2(p[wh])) * 2  # x2: 16 nibble bins carry 4 of 8 bits
    Hbin = int(H * 2)
    return min(Hbin, 15), c


def byte_entropy_histogram(data: bytes, window: int = 2048, step: int = 1024) -> np.ndarray:
    """EMBER ByteEntropyHistogram (Saxe & Berlin 2015): 16x16 joint histogram of
    (sliding-window entropy bin, high nibble), normalised."""
    out = np.zeros((16, 16), dtype=np.int64)
    a = np.frombuffer(data, dtype=np.uint8)
    if a.shape[0] < window:
        Hbin, c = _entropy_bin_counts(a, window)
        out[Hbin, :] += c
    else:
        blocks = np.lib.stride_tricks.sliding_window_view(a, window)[::step]
        for block in blocks:
            Hbin, c = _entropy_bin_counts(block, window)
            out[Hbin, :] += c
    v = out.flatten().astype(np.float32)
    s = v.sum()
    return v / s if s else v


# ------------------------------------------------------------- strings

PRINTABLE = re.compile(rb"[\x20-\x7f]{5,}")
IOC_PATTERNS = {
    "urls": re.compile(rb"https?://[\x21-\x7e]{4,}", re.I),
    "ipv4": re.compile(rb"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"),
    "onion": re.compile(rb"[a-z2-7]{16,56}\.onion", re.I),
    "win_paths": re.compile(rb"c:\\", re.I),
    "registry": re.compile(rb"HKEY_"),
    "base64_blob": re.compile(rb"[A-Za-z0-9+/]{60,}={0,2}"),
    "btc_wallet": re.compile(rb"\b(?:bc1|[13])[a-km-zA-HJ-NP-Z1-9]{25,39}\b"),
    "xmr_wallet": re.compile(rb"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b"),
    "stratum": re.compile(rb"stratum\+(?:tcp|ssl)://", re.I),
}


def string_stats(data: bytes, max_strings: int = 200_000):
    """EMBER-style printable-string statistics. Returns (stats dict, list of strings)."""
    strings = PRINTABLE.findall(data)[:max_strings]
    if strings:
        shifted = np.frombuffer(b"".join(strings), dtype=np.uint8) - 0x20
        dist = np.bincount(shifted, minlength=96).astype(np.float32)
        printables = float(dist.sum())
        p = dist / printables
        wh = np.where(dist)[0]
        H = float(np.sum(-p[wh] * np.log2(p[wh])))
        avlen = float(sum(len(s) for s in strings) / len(strings))
    else:
        dist, printables, H, avlen = np.zeros(96, np.float32), 0.0, 0.0, 0.0
    return {
        "numstrings": len(strings),
        "avlength": avlen,
        "printables": printables,
        "printabledist": dist,
        "entropy": H,
    }, strings


def iocs(data: bytes, limit: int = 25) -> dict:
    """Indicators of compromise found in the raw bytes, for the human report."""
    out = {}
    for name, rx in IOC_PATTERNS.items():
        hits = list(dict.fromkeys(m.group(0)[:200].decode("latin-1") for m in rx.finditer(data)))
        if hits:
            out[name] = hits[:limit]
    return out


def log1p_safe(x: float) -> float:
    return math.log1p(max(0.0, float(x)))
