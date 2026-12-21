"""P0-3: payload modes, redaction, file permissions, export and API access."""
from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from api.server import TOKEN_COOKIE, build_app
from consumer import privacy
from consumer.export import build_export, write_export
from consumer.ingest import ingest
from consumer.main import cli
from consumer.paths import data_dir, default_db
from consumer.storage import Store

from fixtures import SECRET_KEY, call_records, session_record
from test_static_security import _call

PROMPT = "PROMPT-MARKER-4d1f"
ANSWER = "ANSWER-MARKER-9c2e"
FILE_TEXT = "FILE-CONTENT"
SECRETS = (SECRET_KEY, "secret-test-token", "querysecret123")


def _db_text(db: Path) -> str:
    conn = sqlite3.connect(db)
    try:
        dump = "\n".join(conn.iterdump())
    finally:
        conn.close()
    return dump


def _capture(db: Path, mode: str) -> str:
    store = Store(db, payload_mode=mode)
    try:
        records = [session_record(), *call_records(prompt=PROMPT, answer=ANSWER)]
        return ingest(store, records, source="test")[0]["capture_id"]
    finally:
        store.close()


class PayloadModeTests(unittest.TestCase):
    def test_metadata_mode_stores_no_text_or_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "m.db"
            _capture(db, privacy.METADATA)
            dump = _db_text(db)
            for needle in (PROMPT, ANSWER, FILE_TEXT, *SECRETS):
                self.assertNotIn(needle, dump, needle)
            # Behavior metadata survives.
            for needle in ("claude-test", "Bash", "/tmp/out.txt", "input_tokens"):
                self.assertIn(needle, dump)

    def test_redacted_mode_keeps_text_but_masks_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "r.db"
            _capture(db, privacy.REDACTED)
            dump = _db_text(db)
            self.assertIn(PROMPT, dump)
            self.assertIn(ANSWER, dump)
            self.assertNotIn(FILE_TEXT, dump)
            for secret in SECRETS:
                self.assertNotIn(secret, dump, secret)
            self.assertIn(privacy.MASK, dump)

    def test_full_mode_keeps_payloads_but_never_credential_headers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "f.db"
            _capture(db, privacy.FULL)
            dump = _db_text(db)
            for needle in (PROMPT, ANSWER, FILE_TEXT):
                self.assertIn(needle, dump)
            self.assertNotIn("secret-test-token", dump)
            conn = sqlite3.connect(db)
            headers = json.loads(conn.execute("SELECT request_body_json FROM llm_calls").fetchone()[0])["headers"]
            conn.close()
            self.assertEqual(headers["authorization"], privacy.MASK)
            self.assertEqual(headers["x-api-key"], privacy.MASK)

    def test_export_is_never_less_strict_than_requested(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "f.db"
            capture_id = _capture(db, privacy.FULL)
            redacted = json.dumps(build_export(db, capture_id, privacy.REDACTED))
            for secret in SECRETS:
                self.assertNotIn(secret, redacted)
            self.assertNotIn(FILE_TEXT, redacted)
            metadata = json.dumps(build_export(db, capture_id, privacy.METADATA))
            for needle in (PROMPT, ANSWER, *SECRETS):
                self.assertNotIn(needle, metadata)

            # A metadata capture cannot be exported as full.
            meta_db = Path(td) / "m.db"
            meta_id = _capture(meta_db, privacy.METADATA)
            document = build_export(meta_db, meta_id, privacy.FULL)
            self.assertEqual(document["payload_mode"], privacy.METADATA)
            self.assertNotIn(PROMPT, json.dumps(document))


class RedactionTests(unittest.TestCase):
    def test_known_secret_formats_are_masked(self) -> None:
        samples = [
            "key sk-ant-api03-abcdefghijklmnop",
            "openai sk-proj-abcdefghijklmnopqrstuv",
            "gh ghp_abcdefghijklmnopqrstuvwxyz0123",
            # Built at run time so secret scanners do not flag the test source.
            "aws " + "AKIA" + "ABCDEFGHIJKLMNOP",
            "jwt " + ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "c2lnbmF0dXJlMTIz"]),
            "Authorization: Bearer abcdefgh12345678",
            "https://alice:hunter2@example.com/repo.git",
            "export GITHUB_TOKEN=abcdef123456",  # gitleaks:allow (fake test value)
            "curl https://x.test/cb?access_token=abcdef123456&page=2",
            "mysql --password hunter22",
            '{"client_secret": "abcdef123456"}',  # gitleaks:allow (fake test value)
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
        ]
        for sample in samples:
            redacted = privacy.redact_text(sample)
            self.assertIn(privacy.MASK, redacted, sample)
            for fragment in ("abcdefghijklmnop", "hunter2", "abcdef123456", "MIIEow",
                             "c2lnbmF0dXJlMTIz", "ABCDEFGHIJKLMNOP"):
                if fragment in sample:
                    self.assertNotIn(fragment, redacted, sample)
        self.assertIn("page=2", privacy.redact_text(samples[8]))

    def test_counts_and_ordinary_text_are_not_masked(self) -> None:
        for text in ("max_tokens=4096", '"input_tokens": 1234', "the tokenizer splits words",
                     "ls -la /tmp", "status: ok"):
            self.assertEqual(privacy.redact_text(text), text)

    def test_secret_named_json_fields_are_masked(self) -> None:
        value = {"api_key": "x1", "nested": [{"password": "p"}], "max_tokens": 10,
                 "usage": {"input_tokens": 3}}
        out = privacy.redact_json(value)
        self.assertEqual(out["api_key"], privacy.MASK)
        self.assertEqual(out["nested"][0]["password"], privacy.MASK)
        self.assertEqual(out["max_tokens"], 10)
        self.assertEqual(out["usage"]["input_tokens"], 3)


class FilePermissionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old_umask = os.umask(0o022)   # a permissive umask must not matter

    def tearDown(self) -> None:
        os.umask(self._old_umask)

    def test_database_files_are_private(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "nested" / "agentloupe.db"
            store = Store(db)
            store.begin_capture("record")
            store.close()
            self.assertEqual(stat.S_IMODE(db.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(db.parent.stat().st_mode), 0o700)
            for suffix in ("-wal", "-shm"):
                side = Path(str(db) + suffix)
                if side.exists():
                    self.assertEqual(stat.S_IMODE(side.stat().st_mode), 0o600)

    def test_existing_world_readable_database_is_tightened(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "old.db"
            sqlite3.connect(db).close()
            os.chmod(db, 0o644)
            Store(db).close()
            self.assertEqual(stat.S_IMODE(db.stat().st_mode), 0o600)

    def test_default_data_directory_is_private(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with patch.dict(os.environ, {"AGENTLOUPE_HOME": str(Path(td) / "home")}):
                self.assertEqual(default_db(), data_dir() / "agentloupe.db")
                Store(default_db()).close()
                self.assertEqual(stat.S_IMODE(data_dir().stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(default_db().stat().st_mode), 0o600)

    def test_export_file_is_private_and_refuses_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "export.json"
            write_export({"a": 1}, str(out))
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            victim = Path(td) / "victim"
            victim.write_text("keep")
            link = Path(td) / "link.json"
            link.symlink_to(victim)
            with self.assertRaises(OSError):
                write_export({"a": 1}, str(link))
            self.assertEqual(victim.read_text(), "keep")


class ApiAccessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "a.db"
        _capture(self.db, privacy.METADATA)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_token_is_required_for_every_route(self) -> None:
        client = TestClient(build_app(self.db, token="tok-123"), base_url="http://127.0.0.1:7395")
        for path in ("/api/v1/snapshot", "/api/v1/captures", "/api/v1/live/status", "/"):
            self.assertEqual(client.get(path).status_code, 401, path)
        self.assertEqual(client.get("/api/v1/snapshot", headers={"Authorization": "Bearer nope"}).status_code, 401)
        ok = client.get("/api/v1/snapshot", headers={"Authorization": "Bearer tok-123"})
        self.assertEqual(ok.status_code, 200)

    def test_url_token_becomes_an_httponly_cookie(self) -> None:
        client = TestClient(build_app(self.db, token="tok-123"), base_url="http://127.0.0.1:7395")
        response = client.get("/api/v1/captures?token=tok-123&x=1", follow_redirects=False)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/api/v1/captures?x=1")
        cookie = response.headers["set-cookie"]
        self.assertIn(f"{TOKEN_COOKIE}=tok-123", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("samesite=strict", cookie.lower())
        client.cookies.set(TOKEN_COOKIE, "tok-123")
        self.assertEqual(client.get("/api/v1/captures").status_code, 200)

    def test_malformed_credentials_are_rejected_not_errors(self) -> None:
        client = TestClient(build_app(self.db, token="tok-123"), base_url="http://127.0.0.1:7395")
        raw_cookie = f"{TOKEN_COOKIE}=tok-\xe9\xff".encode("latin-1")
        status, _ = asyncio.run(_call(client.app, "/api/v1/captures", [(b"cookie", raw_cookie)]))
        self.assertEqual(status, 401)
        self.assertEqual(client.get("/api/v1/captures?token=%F0%9F%98%80").status_code, 401)

    def test_no_auth_mode_only_answers_loopback_host_names(self) -> None:
        app = build_app(self.db, token=None)
        local = TestClient(app, base_url="http://127.0.0.1:7395")
        self.assertEqual(local.get("/api/v1/captures").status_code, 200)
        rebound = TestClient(app, base_url="http://attacker.example:7395")
        self.assertEqual(rebound.get("/api/v1/captures").status_code, 403)

    def test_responses_carry_security_headers(self) -> None:
        client = TestClient(build_app(self.db, token=None), base_url="http://localhost:7395")
        headers = client.get("/api/v1/healthz").headers
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", headers["content-security-policy"])

    def test_cli_refuses_unauthenticated_network_bind(self) -> None:
        with patch("sys.stderr"):
            code = cli(["serve", "--db", str(self.db), "--host", "0.0.0.0", "--no-auth"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
