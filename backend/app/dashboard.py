"""Serve built assets and proxy a narrow set of requests to FastAPI in process."""

import argparse
import os
import re
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.staticfiles import StaticFiles

from . import ingestion, store, wazuh
from .main import app as api

DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
assets = StaticFiles(directory=DIST, html=True, check_dir=False)
temporary = False
ROUTES = {
    "GET": re.compile(
        r"/(?:health|api/v1/(?:events|alerts|wazuh/alerts|ai/health|mitre/techniques"
        r"|alerts/[a-f0-9]{64}/investigations))"
    ),
    "POST": re.compile(
        r"/api/v1/(?:(?:events|context)/ingest-sample|wazuh/ingest-(?:mitre-)?sample"
        r"|reports/traceguard/[a-f0-9]{64}(?:/[1-9][0-9]{0,18})?"
        r"|reports/wazuh/lab-[a-z0-9-]{1,32}/[0-9]{1,20}\.[0-9]{1,20}"
        r"|alerts/[a-f0-9]{64}/investigate|investigations/[1-9][0-9]{0,18}/review)"
    ),
}


async def dashboard(scope, receive, send):
    if scope["type"] != "http":
        return await api(scope, receive, send)
    req = Request(scope)
    path = scope["path"]
    origin = req.headers.get("origin")
    local = (req.client and req.client.host == "127.0.0.1"
             and req.headers.get("host") == "127.0.0.1:8765")
    allowed = (local and not req.url.query and req.method in ROUTES
               and (not origin or origin == "http://127.0.0.1:8765")
               and req.headers.get("sec-fetch-site", "none") in {"same-origin", "none"})
    if allowed and req.method == "POST":
        size = req.headers.get("content-length", "0")
        allowed = (req.headers.get("x-traceguard") == "dashboard"
                   and not req.headers.get("transfer-encoding")
                   and re.fullmatch("[0-9]{1,3}", size) and int(size) <= 128)
    if allowed and ROUTES[req.method].fullmatch(path):
        target = api
    elif allowed and req.method == "GET" and (
        path == "/" or re.fullmatch(r"/assets/[A-Za-z0-9_.-]+", path)
    ):
        target = assets
    else:
        target = JSONResponse({"detail": "Dashboard route denied"}, status_code=403)

    async def secure(message):
        if message["type"] == "http.response.start":
            message["headers"] = list(message.get("headers", [])) + [
                (b"content-security-policy", b"default-src 'self'; style-src 'self' 'unsafe-inline'; "
                 b"object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
                (b"x-content-type-options", b"nosniff"),
                (b"cache-control", b"no-store"),
                (b"x-traceguard-store", b"temporary" if temporary else b"persistent"),
            ]
        await send(message)

    await target(scope, receive, secure)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--ai", action="store_true")
    parser.add_argument("--samples", action="store_true")
    parser.add_argument("--temporary", action="store_true")
    args = parser.parse_args()
    temporary = args.temporary
    os.environ["TRACEGUARD_OLLAMA_ENABLED"] = str(args.ai).lower()
    with TemporaryDirectory() if args.temporary else nullcontext() as temp:
        if temp:
            store.DATABASE = Path(temp) / "demo.sqlite3"
        if args.samples:
            ingestion.ingest_sample()
            with store.connect() as db:
                store.context.sample(db)
            wazuh.ingest_sample()
            wazuh.ingest_sample(tagged=True)
        uvicorn.run(dashboard, host="127.0.0.1", port=8765, proxy_headers=False, ws="none")
