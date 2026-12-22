"""Start the SecBox web UI:  python -m secbox.web [--port 8765]"""
from __future__ import annotations

import argparse
import ipaddress
import sys


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m secbox.web",
                                 description="SecBox static-analysis web UI (local only)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args(argv)

    if not _is_loopback(args.host):
        print(f"Refusing to listen on {args.host}: the SecBox UI accepts malware uploads and "
              "is meant for this machine only. Use 127.0.0.1.", file=sys.stderr)
        return 2

    import uvicorn
    print(f"SecBox UI starting on http://{args.host}:{args.port}  (Ctrl+C to stop)")
    uvicorn.run("secbox.web.app:app", host=args.host, port=args.port, log_level="info",
                server_header=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
