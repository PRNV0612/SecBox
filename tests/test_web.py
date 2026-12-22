"""Tests for the local web API (no browser, no VM needed)."""
import glob
import os

import pytest
from fastapi.testclient import TestClient

from secbox.web import __main__ as web_main
from secbox.web import app as app_mod

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PE_FILES = sorted(glob.glob(os.path.join(ROOT, "data/pe-test/*.exe")))


@pytest.fixture(scope="module")
def client():
    with TestClient(app_mod.app, base_url="http://localhost") as c:
        yield c


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["executes_files"] is False and body["stores_files"] is False
    assert set(body["models"]) == {"pe", "elf"}
    assert r.headers["cache-control"] == "no-store"


def test_security_headers(client):
    r = client.get("/api/health")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"


@pytest.mark.parametrize("host", ["evil.example", "192.168.1.10:8000", "localhost.evil.com"])
def test_rejects_non_local_host_header(host):
    # DNS-rebinding defence: a page on another origin that resolves to 127.0.0.1
    # still sends its own name in the Host header.
    with TestClient(app_mod.app, base_url=f"http://{host}") as c:
        assert c.get("/api/health").status_code == 400


def test_accepts_loopback_hosts():
    for host in ("127.0.0.1:8000", "localhost:5173", "[::1]:8000"):
        with TestClient(app_mod.app, base_url=f"http://{host}") as c:
            assert c.get("/api/health").status_code == 200


def test_analyze_unknown_format(client):
    r = client.post("/api/analyze", files={"file": ("notes.txt", b"hello http://example.com/x")})
    assert r.status_code == 200
    rep = r.json()
    assert rep["file"]["type"] == "unknown"
    assert rep["verdict"]["label"] in ("unknown", "benign", "malicious")
    assert any("Not a PE or ELF" in c["text"] for c in rep["caveats"])
    assert rep["entropy_profile"]["values"]


@pytest.mark.skipif(not PE_FILES, reason="no PE test files in data/pe-test")
def test_analyze_pe(client):
    path = PE_FILES[0]
    with open(path, "rb") as f:
        r = client.post("/api/analyze", files={"file": (os.path.basename(path), f.read())})
    assert r.status_code == 200
    rep = r.json()
    assert rep["file"]["type"] == "pe"
    assert 0.0 <= rep["verdict"]["score"] <= 1.0
    assert rep["pe"]["sections"]


def test_empty_upload_rejected(client):
    r = client.post("/api/analyze", files={"file": ("empty.bin", b"")})
    assert r.status_code == 400


def test_upload_size_cap(client, monkeypatch):
    monkeypatch.setattr(app_mod, "MAX_UPLOAD", 1024)
    r = client.post("/api/analyze", files={"file": ("big.bin", b"A" * 4096)})
    assert r.status_code == 413


def test_upload_not_written_to_disk(client, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    client.post("/api/analyze", files={"file": ("x.bin", b"MZ" + os.urandom(2048))})
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("raw,expected", [
    ("../../etc/passwd", "passwd"),
    ("C:\\Users\\me\\evil.exe", "evil.exe"),
    ("bad\x00name\x1b[31m.exe", "badname[31m.exe"),
    ("", "upload"),
    (None, "upload"),
])
def test_clean_filename(raw, expected):
    assert app_mod.clean_filename(raw) == expected


def test_entropy_profile():
    zeros = app_mod.entropy_profile(b"\x00" * 10000)
    assert zeros["values"] and max(zeros["values"]) == 0.0
    rnd = app_mod.entropy_profile(os.urandom(200000))
    assert min(rnd["values"]) > 7.0
    assert len(rnd["values"]) <= 256
    assert app_mod.entropy_profile(b"")["values"] == []


def _report(ftype="elf", machine="AARCH64", score=0.47, reasons=()):
    rep = {"file": {"type": ftype},
           "verdict": {"score": score, "models_available": True, "reasons": list(reasons)}}
    if ftype == "elf":
        rep["elf"] = {"machine": machine}
    return rep


def test_caveat_non_x86_elf():
    texts = [c["text"] for c in app_mod.caveats(_report())]
    assert any("x86-64" in t and "AARCH64" in t for t in texts)
    assert not any("x86-64" in t for t in
                   (c["text"] for c in app_mod.caveats(_report(machine="X86_64"))))


def test_caveat_uncertain_score():
    assert any("threshold" in c["text"] for c in app_mod.caveats(_report(score=0.5)))
    assert not any("threshold" in c["text"] for c in app_mod.caveats(_report(score=0.95)))
    # a rule hit explains the score, so no "uncertain" warning
    assert not any("threshold" in c["text"] for c in
                   app_mod.caveats(_report(score=0.6, reasons=["YARA:x(medium)"])))


def test_cli_refuses_non_loopback():
    assert web_main.main(["--host", "0.0.0.0"]) == 2
    assert web_main._is_loopback("127.0.0.1") and web_main._is_loopback("::1")
    assert not web_main._is_loopback("192.168.0.5")
