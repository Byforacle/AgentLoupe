"""P0-4: the UI routes can only ever return files inside the UI directory."""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote

from api.server import build_app, resolve_static

SECRET = "TOP-SECRET-CONTENT"


async def _call(app, raw_path: str, headers: list[tuple[bytes, bytes]] | None = None) -> tuple[int, bytes]:
    """Send one GET exactly as a server would, without client-side normalization.

    Like uvicorn, the routed path is the percent-decoded raw path."""
    path, _, query = raw_path.partition("?")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": unquote(path),
        "raw_path": path.encode("latin-1"),
        "query_string": query.encode("latin-1"),
        "root_path": "",
        "headers": [(b"host", b"127.0.0.1:7395"), *(headers or [])],
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 7395),
    }
    sent: list[dict] = []
    delivered = False

    async def receive():
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.Event().wait()    # the client stays connected

    async def send(message):
        sent.append(message)

    await app(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, body


class StaticTraversalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / "secret.txt").write_text(SECRET)
        (root / "secret.js").write_text(SECRET)
        self.ui = root / "ui"
        (self.ui / "assets" / "sub").mkdir(parents=True)
        (self.ui / "index.html").write_text("<!doctype html><title>AgentLoupe</title>")
        (self.ui / "assets" / "app.js").write_text("console.log('ok')")
        (self.ui / "assets" / "sub" / "x.css").write_text("body{}")
        (self.ui / "assets" / ".hidden.js").write_text(SECRET)
        (self.ui / "assets" / "notes.txt").write_text(SECRET)
        (self.ui / "assets" / "escape.js").symlink_to(root / "secret.js")
        (self.ui / "assets" / "dir-link").symlink_to(root, target_is_directory=True)
        self.app = build_app(root / "missing.db", ui_dir=self.ui, token=None)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def get(self, raw_path: str) -> tuple[int, bytes]:
        return asyncio.run(_call(self.app, raw_path))

    def test_ui_routes_and_assets_are_served(self) -> None:
        for path in ("/", "/timeline", "/conversation/", "/tree", "/prop-graph", "/logs"):
            status, body = self.get(path)
            self.assertEqual(status, 200, path)
            self.assertIn(b"AgentLoupe", body)
        self.assertEqual(self.get("/assets/app.js")[0], 200)
        self.assertEqual(self.get("/assets/sub/x.css")[0], 200)

    def test_traversal_attempts_never_leave_the_ui_directory(self) -> None:
        attempts = [
            "/assets/../secret.txt",
            "/assets/../../secret.js",
            "/assets/%2e%2e/secret.js",
            "/assets/%2E%2E/%2E%2E/secret.js",
            "/assets/..%2fsecret.js",
            "/assets/..%2F..%2Fsecret.js",
            "/assets/%252e%252e/secret.js",
            "/assets/%252e%252e%252fsecret.js",
            "/assets/%2fetc%2fpasswd",
            "/assets//etc/passwd",
            "/assets/..%5csecret.js",
            "/assets/..\\secret.js",
            "/assets/sub/../../secret.js",
            "/assets/escape.js",
            "/assets/dir-link/secret.js",
            "/assets/.hidden.js",
            "/assets/notes.txt",
            "/assets/app.js%00.png",
            "/../secret.txt",
            "/%2e%2e/secret.txt",
            "/secret.txt",
            "/index.html/../../secret.txt",
            "/timeline/../../secret.txt",
            "/assets/",
        ]
        for path in attempts:
            status, body = self.get(path)
            self.assertIn(status, (400, 404), path)
            self.assertNotIn(SECRET.encode(), body, path)

    def test_resolver_rejects_every_escape_form(self) -> None:
        assets = self.ui / "assets"
        self.assertEqual(resolve_static(assets, "app.js"), (assets / "app.js").resolve())
        for candidate in ("", "../secret.js", "sub/../../secret.js", "/etc/passwd",
                          "%2e%2e/secret.js", "a\\b.js", "escape.js", "dir-link/secret.js",
                          ".hidden.js", "notes.txt", "app.js\x00", "sub"):
            self.assertIsNone(resolve_static(assets, candidate), candidate)

    def test_unknown_paths_are_not_a_fallback_to_index(self) -> None:
        self.assertEqual(self.get("/does-not-exist")[0], 404)
        self.assertEqual(self.get("/api/v2/anything")[0], 404)


if __name__ == "__main__":
    unittest.main()
