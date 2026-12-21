"""FastAPI app serving AgentLoupe captures from SQLite, plus the web UI.

Access control: every request needs the access token, presented as a bearer
header, as the HttpOnly cookie set when the printed link is opened, or once as
?token=. Auth can only be switched off on a loopback address, and even then
the Host header must name a loopback host (blocks DNS rebinding).

Static files: only a fixed set of view routes and files inside the UI
directory are served. A requested path is normalized, refused if it holds
traversal or encoded separators, resolved, and served only if the real path
is still inside the UI directory.
"""
from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
from pathlib import Path, PurePosixPath
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response, StreamingResponse

from .models import CaptureInfo, PropGraphResponse, SnapshotResponse
from .snapshot_builder import build_prop_graph, build_snapshot, list_captures

TOKEN_COOKIE = "agentloupe_token"
VIEW_ROUTES = ("timeline", "conversation", "tree", "prop-graph", "logs")
STATIC_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
}
_LOOPBACK_NAMES = {"localhost", "localhost.", "ip6-localhost"}


def is_loopback_host(host: str) -> bool:
    host = host.strip("[]").lower()
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def resolve_static(root: Path, request_path: str) -> Optional[Path]:
    """Map a URL path below /assets/ to a file inside `root`, or None.

    `request_path` is the already percent-decoded path. Anything that still
    looks encoded, climbs a directory, names a hidden file, or resolves
    (through symlinks) outside `root` is refused.
    """
    if not request_path or "\x00" in request_path or "\\" in request_path or "%" in request_path:
        return None
    if request_path.startswith("/"):
        return None
    parts = PurePosixPath(request_path).parts
    if not parts or any(part in ("", ".", "..") or part.startswith(".") for part in parts):
        return None
    if PurePosixPath(request_path).suffix.lower() not in STATIC_TYPES:
        return None
    try:
        root_real = root.resolve(strict=True)
        candidate = (root_real / Path(*parts)).resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not candidate.is_relative_to(root_real) or not candidate.is_file():
        return None
    return candidate


def build_app(
    db_path: Path,
    *,
    ui_dir: Optional[Path] = None,
    live_state: Optional[Any] = None,
    token: Optional[str] = None,
) -> FastAPI:
    """`token=None` disables auth; the CLI only allows that on loopback binds."""
    app = FastAPI(title="AgentLoupe API", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def access_control(request: Request, call_next):
        if token is None:
            host = (request.headers.get("host") or "").rsplit(":", 1)[0]
            if host.startswith("[") and host.endswith("]"):
                host = host[1:-1]
            if not is_loopback_host(host):
                return JSONResponse({"detail": "host not allowed"}, status_code=403)
            return _harden(await call_next(request))

        presented = request.query_params.get("token")
        if presented is not None:
            if not _same(presented, token):
                return _unauthorized(request)
            # Swap the URL token for a cookie so it leaves the address bar.
            remaining = [(k, v) for k, v in parse_qsl(request.url.query) if k != "token"]
            target = request.url.path + (f"?{urlencode(remaining)}" if remaining else "")
            response = RedirectResponse(target, status_code=303)
            response.set_cookie(TOKEN_COOKIE, token, httponly=True, samesite="strict", path="/")
            return _harden(response)

        cookie = request.cookies.get(TOKEN_COOKIE, "")
        auth = request.headers.get("authorization", "")
        bearer = auth[7:] if auth.lower().startswith("bearer ") else ""
        if _same(cookie, token) or (bearer and _same(bearer, token)):
            return _harden(await call_next(request))
        return _unauthorized(request)

    def require_db() -> None:
        if not db_path.exists():
            raise HTTPException(status_code=404, detail="database not found")

    def capture_or_current(capture_id: Optional[str]) -> Optional[str]:
        if capture_id:
            return capture_id
        if live_state is not None:
            return live_state.snapshot().get("capture_id")
        return None

    @app.get("/api/v1/captures", response_model=list[CaptureInfo])
    def captures():
        require_db()
        return list_captures(db_path)

    @app.get("/api/v1/snapshot", response_model=SnapshotResponse)
    def snapshot(
        capture_id: Optional[str] = Query(None, max_length=64),
        audit_limit: int = Query(50000, ge=1, le=200000),
        audit_since_ms: Optional[int] = Query(None, ge=0),
    ):
        require_db()
        result = build_snapshot(
            db_path,
            capture_id=capture_or_current(capture_id),
            audit_limit=audit_limit,
            audit_since_ms=audit_since_ms,
        )
        if result is None:
            raise HTTPException(status_code=404, detail="capture not found")
        return result

    @app.get("/api/v1/prop_graph", response_model=PropGraphResponse)
    def prop_graph(capture_id: Optional[str] = Query(None, max_length=64)):
        require_db()
        result = build_prop_graph(db_path, capture_id=capture_or_current(capture_id))
        if result is None:
            raise HTTPException(status_code=404, detail="capture not found")
        return result

    @app.get("/api/v1/healthz")
    def healthz():
        return {"ok": True, "db_exists": db_path.exists()}

    @app.get("/api/v1/live/status")
    def live_status():
        if live_state is None:
            return {"live": False}
        return live_state.snapshot()

    @app.get("/api/v1/live/events")
    async def live_events():
        if live_state is None:
            raise HTTPException(status_code=404, detail="live mode is not enabled")

        async def stream():
            last_sequence = -1
            while True:
                state = live_state.snapshot()
                sequence = state.get("sequence", 0)
                if sequence != last_sequence:
                    last_sequence = sequence
                    yield f"event: revision\ndata: {json.dumps(state, ensure_ascii=False)}\n\n"
                await asyncio.sleep(0.5)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    if ui_dir is not None:
        index = ui_dir / "index.html"
        assets = ui_dir / "assets"

        def page() -> Response:
            if not index.is_file():
                raise HTTPException(status_code=404, detail="web UI not found")
            return FileResponse(index, media_type="text/html; charset=utf-8",
                                headers={"Cache-Control": "no-store"})

        @app.get("/", include_in_schema=False)
        def root_page():
            return page()

        for view in VIEW_ROUTES:
            app.add_api_route(f"/{view}", page, methods=["GET"], include_in_schema=False)
            app.add_api_route(f"/{view}/", page, methods=["GET"], include_in_schema=False)

        @app.get("/assets/{asset_path:path}", include_in_schema=False)
        def asset(asset_path: str):
            found = resolve_static(assets, asset_path)
            if found is None:
                raise HTTPException(status_code=404, detail="not found")
            return FileResponse(found, media_type=STATIC_TYPES[found.suffix.lower()],
                                headers={"Cache-Control": "no-cache"})

    return app


def _same(presented: str, token: str) -> bool:
    return hmac.compare_digest(presented.encode("utf-8", "replace"), token.encode("utf-8"))


def _harden(response: Response) -> Response:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    )
    return response


def _unauthorized(request: Request) -> Response:
    if request.url.path.startswith("/api/"):
        return _harden(JSONResponse({"detail": "access token required"}, status_code=401))
    body = (
        "<!doctype html><meta charset='utf-8'><title>AgentLoupe</title>"
        "<h1>Access token required</h1>"
        "<p>Open the link that <code>agentloupe</code> printed when it started. "
        "It contains the access token for this session.</p>"
    )
    return _harden(Response(body, status_code=401, media_type="text/html; charset=utf-8"))
