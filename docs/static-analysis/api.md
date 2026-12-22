# HTTP API

The web UI is a thin page over two endpoints. You can call them from scripts while
`python -m secbox.web` is running. The API only answers on your own computer.

## `GET /api/health`

```bash
curl -s http://127.0.0.1:8765/api/health
```

```json
{
  "version": "1.0",
  "models": { "pe": true, "elf": true },
  "yara": { "sources": { "yara-forge": 5088, "secbox": 10 }, "total": 5098 },
  "max_upload_mb": 64,
  "executes_files": false,
  "stores_files": false
}
```

## `POST /api/analyze`

Send the file as multipart form field `file`:

```bash
curl -s -F "file=@path/to/sample.exe" http://127.0.0.1:8765/api/analyze > report.json
```

From Python:

```python
import httpx

with open("sample.exe", "rb") as f:
    r = httpx.post("http://127.0.0.1:8765/api/analyze", files={"file": ("sample.exe", f)})
r.raise_for_status()
print(r.json()["verdict"])
```

The response is the full report: `file`, `verdict`, `caveats`, `pe` or `elf`,
`iocs`, `yara`, `entropy_profile`, `timing_ms`. See [Reading a report](reports.md).

## Errors

Errors are JSON: `{"detail": "..."}`.

| Status | When |
|---|---|
| `400` | Empty file, or the request's `Host` isn't `localhost`, `127.0.0.1` or `[::1]` |
| `413` | File larger than the upload limit (`SECBOX_MAX_UPLOAD_MB`, default 64) |
| `503` (page only) | The UI hasn't been built; the API still works |

## Limits and settings

| Variable | Default | Meaning |
|---|---|---|
| `SECBOX_MAX_UPLOAD_MB` | `64` | Largest file accepted |
| `SECBOX_MAX_CONCURRENT` | `2` | Analyses running at once; more requests wait |

The server never listens on a network address and has no authentication, because
only programs on your own computer can reach it. Don't put it behind a proxy that
exposes it to a network.
