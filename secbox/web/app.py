"""SecBox static-analysis web API (FastAPI).

Serves a local-only UI for static analysis + ML verdict. Design rules:

* Uploaded files are analysed **in memory** and never written to disk or executed.
* Nothing is stored between requests (no history).
* The server only answers requests whose Host header is a loopback name, which
  blocks DNS-rebinding attacks from websites open in the same browser.
* Every response carries a strict Content-Security-Policy; the UI renders all
  sample-derived text as plain text, never as HTML.
"""
from __future__ import annotations

import asyncio
import math
import os
import re
import unicodedata
from contextlib import asynccontextmanager
from pathlib import Path

import numpy as np
from fastapi import FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from .. import verdict as verdict_mod
from ..ml import predict
from ..static import analyzer, yara_scan

VERSION = "1.0"
STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_UPLOAD_MB = int(os.environ.get("SECBOX_MAX_UPLOAD_MB", "64"))
MAX_UPLOAD = MAX_UPLOAD_MB * 1024 * 1024
MAX_CONCURRENT = int(os.environ.get("SECBOX_MAX_CONCURRENT", "2"))
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "[::1]", "::1"}
UNCERTAIN_BAND = (0.35, 0.65)

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


# ----------------------------------------------------------------- helpers
def model_status() -> dict:
    """Which trained models are on disk (checked by file, without loading)."""
    def has(prefix: str) -> bool:
        return any((predict.MODELS / f"{prefix}_{kind}.joblib").exists()
                   for kind in ("lightgbm", "randomforest"))
    return {"pe": has("pe"), "elf": has("elf")}


def yara_status() -> dict:
    sources = {}
    for source, rules in yara_scan._rules():
        sources[source] = sum(1 for _ in rules)
    return {"sources": sources, "total": sum(sources.values())}


def clean_filename(name: str | None) -> str:
    """Display-only file name: basename, no control characters, bounded length."""
    name = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if unicodedata.category(ch)[0] != "C")
    return name.strip()[:200] or "upload"


def entropy_profile(data: bytes, points: int = 256, min_chunk: int = 256) -> dict:
    """Shannon entropy over equal chunks of the file, for the entropy chart."""
    n = len(data)
    if n == 0:
        return {"chunk_size": 0, "values": []}
    chunk = max(min_chunk, math.ceil(n / points))
    arr = np.frombuffer(data, dtype=np.uint8)
    values = []
    for start in range(0, n, chunk):
        part = arr[start:start + chunk]
        counts = np.bincount(part, minlength=256)
        p = counts[counts > 0] / len(part)
        values.append(round(float(-(p * np.log2(p)).sum()), 3))
    return {"chunk_size": chunk, "values": values}


def caveats(report: dict) -> list[dict]:
    """Plain-language warnings that tell the analyst how far to trust the verdict."""
    out = []
    ftype = report["file"]["type"]
    v = report.get("verdict", {})
    models = model_status()
    if ftype == "unknown":
        out.append({"level": "info", "text": "Not a PE or ELF file. Only hashes, entropy, "
                    "strings/IOCs and YARA were run; there is no ML verdict."})
    elif not models.get(ftype):
        out.append({"level": "warn", "text": f"No trained {ftype.upper()} model is installed, "
                    "so there is no ML score. See docs/WEB_UI.md to train or install models."})
    if ftype == "pe" and not report.get("pe", {}).get("parsed", True):
        out.append({"level": "warn", "text": "The PE structure could not be fully parsed. "
                    "Malformed headers are common in packed or tampered files."})
    if ftype == "elf":
        machine = (report.get("elf") or {}).get("machine")
        if machine and machine != "X86_64":
            out.append({"level": "warn", "text": f"The ELF model was trained on x86-64 binaries "
                        f"only. This file is {machine}, so treat the ML score as a weak signal."})
    score = v.get("score")
    if v.get("models_available") and score is not None and \
            UNCERTAIN_BAND[0] <= score <= UNCERTAIN_BAND[1] and not v.get("reasons"):
        out.append({"level": "warn", "text": f"The score ({score:.2f}) is close to the 0.5 "
                    "decision threshold. Treat this verdict as uncertain."})
    out.append({"level": "info", "text": "Static analysis only: the file was not executed. "
                "Behaviour hidden until runtime (droppers, packed payloads) is not visible here."})
    return out


def to_jsonable(o):
    if isinstance(o, dict):
        return {str(k): to_jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple, set)):
        return [to_jsonable(x) for x in o]
    if isinstance(o, np.integer):
        return int(o)
    if isinstance(o, np.floating):
        f = float(o)
        return f if math.isfinite(f) else None
    if isinstance(o, float):
        return o if math.isfinite(o) else None
    if isinstance(o, np.ndarray):
        return to_jsonable(o.tolist())
    if isinstance(o, bytes):
        return o.decode("latin-1")
    return o


def analyze(data: bytes, name: str) -> dict:
    report, vec = analyzer.analyze_bytes(data, name)
    report["verdict"] = verdict_mod.assess(report, vec)
    report["entropy_profile"] = entropy_profile(data)
    report["caveats"] = caveats(report)
    return to_jsonable(report)


async def read_capped(upload: UploadFile, limit: int) -> bytes:
    buf = bytearray()
    while chunk := await upload.read(1024 * 1024):
        buf += chunk
        if len(buf) > limit:
            raise HTTPException(413, f"File is larger than the {MAX_UPLOAD_MB} MB limit.")
    return bytes(buf)


# ----------------------------------------------------------------- app
@asynccontextmanager
async def lifespan(app: FastAPI):
    # warm the caches so the first upload is fast
    await run_in_threadpool(yara_scan._rules)
    for prefix in ("pe", "elf"):
        await run_in_threadpool(predict._best, prefix)
    yield


app = FastAPI(title="SecBox", version=VERSION, lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)
_slots = asyncio.Semaphore(MAX_CONCURRENT)

_HOST_RE = re.compile(r"^(\[[^\]]+\]|[^:]+)(:\d+)?$")


@app.middleware("http")
async def guard(request: Request, call_next):
    host = request.headers.get("host", "")
    m = _HOST_RE.match(host)
    if not m or m.group(1).lower() not in ALLOWED_HOSTS:
        return PlainTextResponse("SecBox only answers on localhost.", status_code=400)
    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/health")
async def health():
    return {"version": VERSION, "models": model_status(), "yara": yara_status(),
            "max_upload_mb": MAX_UPLOAD_MB, "executes_files": False, "stores_files": False}


@app.post("/api/analyze")
async def analyze_endpoint(file: UploadFile):
    data = await read_capped(file, MAX_UPLOAD)
    if not data:
        raise HTTPException(400, "The file is empty.")
    name = clean_filename(file.filename)
    async with _slots:
        try:
            report = await run_in_threadpool(analyze, data, name)
        finally:
            del data
    return JSONResponse(report)


if (STATIC_DIR / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="assets")

    @app.get("/")
    async def index():
        return FileResponse(STATIC_DIR / "index.html")
else:
    @app.get("/")
    async def index_missing():
        return PlainTextResponse(
            "The SecBox UI has not been built yet.\n\n"
            "  cd web && npm install && npm run build\n\n"
            "then restart: python -m secbox.web\n", status_code=503)
