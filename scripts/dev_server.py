"""Локальный сервер, повторяющий Vercel: отдаёт index.html и маршрутизирует /api/<name> в api/<name>.py.

    python scripts/dev_server.py            # http://localhost:8000
"""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path

from aiohttp import web
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
load_dotenv(ROOT / ".env")

APPS = {name: importlib.import_module(f"api.{name}").app for name in ("check", "ask", "webhook")}


async def index(_: web.Request) -> web.FileResponse:
    return web.FileResponse(ROOT / "index.html", headers={"Cache-Control": "no-cache"})


STATIC = {".css": "text/css", ".js": "application/javascript", ".svg": "image/svg+xml",
          ".png": "image/png", ".ico": "image/x-icon", ".webp": "image/webp"}


async def static(request: web.Request) -> web.FileResponse:
    path = (ROOT / request.match_info["file"]).resolve()
    if path.parent != ROOT or path.suffix not in STATIC or not path.is_file():
        raise web.HTTPNotFound()
    return web.FileResponse(path, headers={"Content-Type": STATIC[path.suffix], "Cache-Control": "no-cache"})


async def api(request: web.Request) -> web.Response:
    app = APPS.get(request.match_info["name"])
    if app is None:
        raise web.HTTPNotFound()
    body = await request.read()
    scope = {"type": "http", "method": request.method, "path": request.path,
             "headers": [(k.lower().encode(), v.encode()) for k, v in request.headers.items()]}
    sent = {"status": 500, "headers": [], "body": b""}

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(msg):
        if msg["type"] == "http.response.start":
            sent["status"], sent["headers"] = msg["status"], msg.get("headers", [])
        else:
            sent["body"] += msg.get("body", b"")

    await app(scope, receive, send)
    headers = {k.decode(): v.decode() for k, v in sent["headers"]}
    return web.Response(status=sent["status"], body=sent["body"], headers=headers)


def main() -> None:
    app = web.Application(client_max_size=8 * 1024 * 1024)
    app.router.add_get("/", index)
    app.router.add_route("*", "/api/{name}", api)
    app.router.add_get("/{file}", static)
    web.run_app(app, host="127.0.0.1", port=int(os.getenv("PORT", "8000")))


if __name__ == "__main__":
    main()
