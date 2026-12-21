"""SQLite persistence.

Each Store writes into one capture at a time (see `begin_capture`). Row ids are
hashes over (capture_id, kind, natural key), so a new capture can never replace
rows of an earlier one even though the kernel's chain_id counter restarts at 1
for every collector run.

LLM calls are written twice: a row in `llm_calls`, and a prompt/response pair
in `audit_events` that the timeline, log and conversation views read. What the
payload columns contain depends on the capture's payload mode (privacy.py).
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from agentloupe.contracts import SCHEMA_VERSION
from . import privacy
from .chain_grouper import LlmCall
from .paths import secure_file, tighten_sqlite_files
from .prop_handler import prop_to_audit
from .record_decoder import record_data_text

_SCHEMA_FILE = Path(__file__).resolve().parent / "schema.sql"
LEGACY_CAPTURE_ID = "legacy"

# Tables holding rows of one capture.
FACT_TABLES = (
    "llm_calls",
    "token_usage",
    "tool_calls",
    "audit_events",
    "process_nodes",
    "network_targets",
)


def _id_for(*parts: object) -> str:
    raw = "|".join(str(p) for p in parts).encode()
    return hashlib.sha1(raw).hexdigest()[:20]


def _now_ms() -> int:
    return int(time.time() * 1000)


def new_capture_id(now_ms: Optional[int] = None) -> str:
    stamp = datetime.fromtimestamp((now_ms or _now_ms()) / 1000, tz=timezone.utc)
    return f"cap-{stamp:%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"


class Store:
    def __init__(self, db_path: str | Path, *, payload_mode: str = privacy.METADATA) -> None:
        if payload_mode not in privacy.MODES:
            raise ValueError(f"unknown payload mode: {payload_mode}")
        self.path = Path(db_path)
        secure_file(self.path)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        # Deleted captures are overwritten on disk instead of left in free pages.
        self.conn.execute("PRAGMA secure_delete=ON")
        tighten_sqlite_files(self.path)
        self.payload_mode = payload_mode
        self.capture_id: str = LEGACY_CAPTURE_ID
        self.clock_offset_ns: Optional[int] = None
        self._init_schema()

    # --- schema --------------------------------------------------------------

    def _init_schema(self) -> None:
        self._add_capture_columns()
        self.conn.executescript(_SCHEMA_FILE.read_text())
        self.conn.executescript(
            "\n".join(
                [
                    "CREATE INDEX IF NOT EXISTS idx_captures_started ON captures(started_at_ms);",
                    "CREATE INDEX IF NOT EXISTS idx_llm_calls_capture ON llm_calls(capture_id, start_timestamp_ms);",
                    "CREATE INDEX IF NOT EXISTS idx_llm_calls_chain ON llm_calls(capture_id, chain_id);",
                    "CREATE INDEX IF NOT EXISTS idx_token_capture ON token_usage(capture_id, timestamp_ms);",
                    "CREATE INDEX IF NOT EXISTS idx_tool_capture ON tool_calls(capture_id, timestamp_ms);",
                    "CREATE INDEX IF NOT EXISTS idx_audit_capture_time ON audit_events(capture_id, timestamp_ms);",
                    "CREATE INDEX IF NOT EXISTS idx_audit_capture_type ON audit_events(capture_id, audit_type);",
                    "CREATE INDEX IF NOT EXISTS idx_process_capture ON process_nodes(capture_id, pid);",
                    "CREATE INDEX IF NOT EXISTS idx_network_capture ON network_targets(capture_id, host);",
                ]
            )
        )
        self._migrate_data()
        self.conn.commit()
        tighten_sqlite_files(self.path)

    def _columns(self, table: str) -> set[str]:
        return {row[1] for row in self.conn.execute(f"PRAGMA table_info({table})")}

    def _add_capture_columns(self) -> None:
        """Bring a pre-capture (schema 1-3) file up to the current columns."""
        for table in FACT_TABLES:
            columns = self._columns(table)
            if not columns:
                continue    # table does not exist yet; schema.sql creates it
            if "capture_id" not in columns:
                self.conn.execute(
                    f"ALTER TABLE {table} ADD COLUMN capture_id TEXT NOT NULL "
                    f"DEFAULT '{LEGACY_CAPTURE_ID}'"
                )
            if table in ("llm_calls", "audit_events", "tool_calls") and "chain_id" not in columns:
                self.conn.execute(f"ALTER TABLE {table} ADD COLUMN chain_id INTEGER")
            if table == "process_nodes" and "attributes_json" not in columns:
                self.conn.execute(
                    "ALTER TABLE process_nodes ADD COLUMN attributes_json TEXT NOT NULL DEFAULT '{}'"
                )

    def _migrate_data(self) -> None:
        applied = {row[0] for row in self.conn.execute("SELECT version FROM schema_migrations")}
        if 2 not in applied:
            self._migrate_process_attributes()
            self._mark_migration(2, "process_node_attributes")
        if 3 not in applied:
            self._mark_migration(3, "network_target_idempotency")
        if SCHEMA_VERSION not in applied:
            self._adopt_legacy_rows()
            self._mark_migration(SCHEMA_VERSION, "capture_ids")

    def _mark_migration(self, version: int, name: str) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, name) VALUES (?, ?)",
            (version, name),
        )

    def _migrate_process_attributes(self) -> None:
        rows = self.conn.execute(
            "SELECT id, status, attributes_json FROM process_nodes WHERE status IS NOT NULL"
        ).fetchall()
        for process_id, status, attributes_json in rows:
            try:
                legacy = json.loads(status)
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(legacy, dict) or "thread_comms" not in legacy:
                continue
            try:
                attributes = json.loads(attributes_json or "{}")
            except json.JSONDecodeError:
                attributes = {}
            if not isinstance(attributes, dict):
                attributes = {}
            attributes.setdefault("thread_comms", legacy["thread_comms"])
            self.conn.execute(
                "UPDATE process_nodes SET status = NULL, attributes_json = ? WHERE id = ?",
                (json.dumps(attributes, ensure_ascii=False), process_id),
            )

    def _adopt_legacy_rows(self) -> None:
        """Rows written before captures existed form one 'legacy' capture."""
        has_rows = any(
            self.conn.execute(
                f"SELECT 1 FROM {table} WHERE capture_id = ? LIMIT 1", (LEGACY_CAPTURE_ID,)
            ).fetchone()
            for table in FACT_TABLES
        )
        if not has_rows:
            return
        first = self.conn.execute(
            "SELECT MIN(start_timestamp_ms) FROM llm_calls WHERE capture_id = ?",
            (LEGACY_CAPTURE_ID,),
        ).fetchone()[0]
        self.conn.execute(
            """INSERT OR IGNORE INTO captures
                 (id, kind, started_at_ms, ended_at_ms, status, payload_mode, source)
               VALUES (?, 'legacy', ?, ?, 'complete', 'unknown', 'pre-capture database')""",
            (LEGACY_CAPTURE_ID, _now_ms(), _now_ms()),
        )
        if first is not None:
            self.conn.execute(
                "UPDATE captures SET attributes_json = ? WHERE id = ?",
                (json.dumps({"first_event_ms": first}), LEGACY_CAPTURE_ID),
            )

    # --- captures ------------------------------------------------------------

    def begin_capture(
        self,
        kind: str,
        *,
        scope: Optional[dict] = None,
        command: Optional[list[str]] = None,
        source: Optional[str] = None,
        attributes: Optional[dict] = None,
    ) -> str:
        capture_id = new_capture_id()
        self.conn.execute(
            """INSERT INTO captures
                 (id, kind, started_at_ms, status, payload_mode, scope_json,
                  command_json, source, attributes_json)
               VALUES (?, ?, ?, 'running', ?, ?, ?, ?, ?)""",
            (
                capture_id,
                kind,
                _now_ms(),
                self.payload_mode,
                json.dumps(scope or {}, ensure_ascii=False),
                json.dumps(privacy.shape_argv(list(command or []), self.payload_mode),
                           ensure_ascii=False),
                source,
                json.dumps({**(attributes or {}), "owner_pid": os.getpid()}, ensure_ascii=False),
            ),
        )
        self.conn.commit()
        self.capture_id = capture_id
        self.clock_offset_ns = None
        return capture_id

    def note_session(self, record: dict) -> None:
        """Apply the collector's SESSION header to the current capture."""
        mono, real = record.get("monotonic_ns"), record.get("realtime_ns")
        if isinstance(mono, int) and isinstance(real, int) and mono > 0 and real > 0:
            self.clock_offset_ns = real - mono
        self.conn.execute(
            """UPDATE captures SET collector_run_id = ?, clock_offset_ns = ?,
                      attributes_json = json_patch(attributes_json, ?)
                WHERE id = ?""",
            (
                record.get("run_id"),
                self.clock_offset_ns,
                json.dumps({
                    "collector_version": record.get("collector_version"),
                    "collector_scope": record.get("scope"),
                    "collector_payload": record.get("payload"),
                    "net_prop": record.get("net_prop"),
                    "tls_targets": record.get("tls_targets") or [],
                }, ensure_ascii=False),
                self.capture_id,
            ),
        )
        self.conn.commit()

    def end_capture(self, status: str = "complete") -> None:
        self.conn.execute(
            "UPDATE captures SET ended_at_ms = ?, status = ? WHERE id = ?",
            (_now_ms(), status, self.capture_id),
        )
        self.conn.commit()

    def list_captures(self) -> list[dict]:
        self.conn.row_factory = sqlite3.Row
        try:
            rows = self.conn.execute(
                """SELECT c.*,
                          (SELECT COUNT(*) FROM llm_calls l WHERE l.capture_id = c.id) AS llm_calls,
                          (SELECT COUNT(*) FROM audit_events a WHERE a.capture_id = c.id) AS audit_events
                     FROM captures c ORDER BY started_at_ms DESC"""
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            self.conn.row_factory = None

    def delete_capture(self, capture_id: str) -> bool:
        exists = self.conn.execute(
            "SELECT 1 FROM captures WHERE id = ?", (capture_id,)
        ).fetchone()
        for table in FACT_TABLES:
            self.conn.execute(f"DELETE FROM {table} WHERE capture_id = ?", (capture_id,))
        self.conn.execute("DELETE FROM captures WHERE id = ?", (capture_id,))
        self.conn.commit()
        self.checkpoint()
        return exists is not None

    def prune(self, older_than_days: float) -> list[str]:
        """Delete finished captures that started more than N days ago."""
        if older_than_days <= 0:
            return []
        cutoff = _now_ms() - int(older_than_days * 86_400_000)
        ids = [
            row[0]
            for row in self.conn.execute(
                "SELECT id FROM captures WHERE started_at_ms < ? AND status != 'running'",
                (cutoff,),
            )
        ]
        for capture_id in ids:
            self.delete_capture(capture_id)
        return ids

    def recover_interrupted(self) -> int:
        """Mark 'running' captures whose owning process is gone as interrupted."""
        rows = self.conn.execute(
            "SELECT id, json_extract(attributes_json, '$.owner_pid') FROM captures "
            "WHERE status = 'running'"
        ).fetchall()
        stale = [capture_id for capture_id, owner in rows if not _process_alive(owner)]
        for capture_id in stale:
            self.conn.execute(
                "UPDATE captures SET status = 'interrupted' WHERE id = ?", (capture_id,)
            )
        self.conn.commit()
        return len(stale)

    def checkpoint(self) -> None:
        """Fold the WAL into the main file so deleted pages do not linger there."""
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def close(self) -> None:
        self.conn.close()
        tighten_sqlite_files(self.path)

    # --- helpers -------------------------------------------------------------

    def _ms(self, ns: Optional[int]) -> int:
        """Kernel CLOCK_MONOTONIC ns -> wall-clock ms when the offset is known."""
        if not ns:
            return 0
        if self.clock_offset_ns is not None:
            return (ns + self.clock_offset_ns) // 1_000_000
        return ns // 1_000_000

    def _key(self, *parts: object) -> str:
        return _id_for(self.capture_id, *parts)

    # --- writers -------------------------------------------------------------

    def write_calls(self, calls: Iterable[LlmCall]) -> None:
        cur = self.conn.cursor()
        for call in calls:
            self._write_call(cur, call)
        self.conn.commit()

    def _write_call(self, cur: sqlite3.Cursor, call: LlmCall) -> None:
        if call.start_ts_ns == 0:
            return
        mode = self.payload_mode
        call_id = self._key("llm", call.chain_id)
        previous = cur.execute(
            "SELECT pid, host, path FROM llm_calls WHERE id = ?", (call_id,)
        ).fetchone()
        start_ms = self._ms(call.start_ts_ns)
        end_ms = self._ms(call.end_ts_ns) if call.end_ts_ns else None
        request_payload = privacy.shape_request(self._request_payload(call), mode)
        response_payload = privacy.shape_response(self._response_payload(call), mode)
        path = privacy.redact_url(call.path)   # URL credentials are masked in every mode

        cur.execute(
            """INSERT OR REPLACE INTO llm_calls (
                id, capture_id, chain_id, start_timestamp_ms, end_timestamp_ms, pid, comm,
                provider, model, host, path, status_code,
                request_body_json, response_body_json, view_source, confidence
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                call_id, self.capture_id, call.chain_id, start_ms, end_ms, call.pid, call.comm,
                call.provider, call.model, call.host or None, path or None,
                call.sse.status_code,
                json.dumps(request_payload, ensure_ascii=False),
                json.dumps(response_payload, ensure_ascii=False),
                "agentloupe", 1.0,
            ),
        )

        usage = call.sse.usage or {}
        if usage:
            cur.execute(
                """INSERT OR REPLACE INTO token_usage (
                    id, capture_id, llm_call_id, timestamp_ms, pid, comm,
                    provider, model, input_tokens, output_tokens,
                    cache_creation_tokens, cache_read_tokens, total_tokens,
                    source, view_source, confidence
                  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    self._key("tok", call.chain_id), self.capture_id, call_id,
                    end_ms or start_ms, call.pid, call.comm, call.provider, call.model,
                    int(usage.get("input_tokens", 0) or 0),
                    int(usage.get("output_tokens", 0) or 0),
                    int(usage.get("cache_creation_input_tokens", 0) or 0),
                    int(usage.get("cache_read_input_tokens", 0) or 0),
                    int(usage.get("total_tokens")
                        or (usage.get("input_tokens") or 0) + (usage.get("output_tokens") or 0)),
                    "sse_usage", "agentloupe", 1.0,
                ),
            )

        for tb in call.tool_calls:
            tool_input = tb.input if tb.input else (tb.input_partial_json or None)
            tool_input = privacy.shape_tool_input(tool_input, mode)
            cur.execute(
                """INSERT OR REPLACE INTO tool_calls (
                    id, capture_id, chain_id, session_id, conversation_id, timestamp_ms,
                    start_timestamp_ms, end_timestamp_ms, duration_ms,
                    tool_name, tool_call_id, status,
                    input_json, output_json, related_pid, related_event_id,
                    view_source, confidence
                  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    self._key("tool", call.chain_id, tb.index, tb.id), self.capture_id,
                    call.chain_id, None, call_id, end_ms or start_ms, start_ms, end_ms,
                    (end_ms - start_ms) if end_ms else None,
                    tb.name or None, tb.id or None, "issued",
                    json.dumps(tool_input, ensure_ascii=False)
                    if isinstance(tool_input, (dict, list)) else tool_input,
                    None, call.pid, None, "agentloupe", 1.0,
                ),
            )

        first_read = call.first_read_ts_ns or None
        last_read = call.last_read_ts_ns or None
        response_ts_ms = self._ms(last_read) if last_read else (end_ms or start_ms)
        prompt_ts_ms = self._ms(first_read) if not start_ms and first_read else start_ms
        target = f"{call.host}{path}" if call.host else path
        tool_calls = [
            {
                "id": tb.id, "name": tb.name, "input": tb.input,
                "input_partial_json": tb.input_partial_json,
                "input_parse_ok": tb.input_parse_ok, "index": tb.index,
            }
            for tb in call.tool_calls
        ]
        common_meta = {
            "chain_id": call.chain_id,
            "pid": call.pid,
            "tid": call.tid,
            "comm": call.comm,
            "host": call.host,
            "path": path,
            "provider": call.provider,
            "model": call.model,
            "message_id": call.message_id or call.sse.message_id,
            "request_id": call.request_id,
            "traceparent": call.traceparent,
            "payload_mode": mode,
        }
        n_writes = max(call.write_record_count, len(call.write_records))
        n_reads = max(call.read_record_count, len(call.read_records))
        prompt_details = {
            **common_meta,
            "request": request_payload,
            "n_write_records": n_writes,
            "start_timestamp_ms": start_ms,
        }
        response_details = {
            **common_meta,
            "status_code": call.sse.status_code,
            "response": response_payload,
            "tool_calls": privacy.shape_tool_calls(tool_calls, mode),
            "usage": dict(usage),
            "stop_reason": call.sse.stop_reason,
            "fallback_read_count": call.fallback_read_count,
            "n_read_records": n_reads,
            "end_timestamp_ms": end_ms,
        }
        if self._response_failed(call):
            status = "error"
        elif call.sse.status_code and 200 <= call.sse.status_code < 300:
            status = "ok"
        else:
            status = None
        summary = self._response_summary(call) if mode != privacy.METADATA else (
            f"{len(call.sse.response_text or '')} chars, {len(call.tool_calls)} tool calls"
        )
        if mode == privacy.REDACTED:
            summary = privacy.redact_text(summary)
        for audit_id, ts_ms, audit_type, action, row_status, text, details in (
            (self._key("audit_llm_prompt", call.chain_id), prompt_ts_ms, "llm_prompt",
             "llm.prompt", "ok", f"{call.provider}/{call.model or '?'}: prompt ({n_writes} writes)",
             prompt_details),
            (self._key("audit_llm_response", call.chain_id), response_ts_ms, "llm_response",
             "llm.response", status, f"{call.provider}/{call.model or '?'}: {summary[:120]}",
             response_details),
        ):
            cur.execute(
                """INSERT OR REPLACE INTO audit_events (
                    id, capture_id, chain_id, timestamp_ms, audit_type, pid, comm,
                    subject, action, target, status, summary, details_json
                  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    audit_id, self.capture_id, call.chain_id, ts_ms, audit_type, call.pid,
                    call.comm, f"chain {call.chain_id}", action, target, row_status, text,
                    json.dumps(details, ensure_ascii=False),
                ),
            )

        affected: set[tuple[Optional[int], str, str]] = set()
        if previous is not None and previous[1]:
            affected.add((previous[0], previous[1], previous[2] or ""))
        if call.host:
            affected.add((call.pid, call.host, path or ""))
        for target_key in affected:
            self._refresh_network_target(cur, target_key)

    @staticmethod
    def _stored_response_failed(status_code: Optional[int], response_json: Optional[str]) -> bool:
        if status_code is not None and status_code >= 400:
            return True
        if not response_json:
            return False
        try:
            payload = json.loads(response_json)
        except json.JSONDecodeError:
            return False
        error = payload.get("error") if isinstance(payload, dict) else None
        has_error = isinstance(error, dict) and any(error.values())
        return isinstance(payload, dict) and bool(has_error or payload.get("decode_error"))

    def _refresh_network_target(
        self, cur: sqlite3.Cursor, target: tuple[Optional[int], str, str]
    ) -> None:
        """Recompute one aggregate so repeated materialization stays idempotent."""
        pid, host, path = target
        net_id = self._key("net", pid or 0, host, path)
        rows = cur.execute(
            """SELECT comm, start_timestamp_ms, end_timestamp_ms, status_code, response_body_json
                 FROM llm_calls
                WHERE capture_id = ? AND pid IS ? AND host = ? AND COALESCE(path, '') = ?
                ORDER BY start_timestamp_ms""",
            (self.capture_id, pid, host, path),
        ).fetchall()
        if not rows:
            cur.execute("DELETE FROM network_targets WHERE id = ?", (net_id,))
            return
        cur.execute(
            """INSERT INTO network_targets (
                id, capture_id, pid, comm, host, path, count, error_count,
                first_timestamp_ms, last_timestamp_ms
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(id) DO UPDATE SET
                comm = excluded.comm, count = excluded.count,
                error_count = excluded.error_count,
                first_timestamp_ms = excluded.first_timestamp_ms,
                last_timestamp_ms = excluded.last_timestamp_ms""",
            (
                net_id, self.capture_id, pid,
                next((row[0] for row in reversed(rows) if row[0]), None),
                host, path or None, len(rows),
                sum(1 for row in rows if self._stored_response_failed(row[3], row[4])),
                min(row[1] for row in rows),
                max((row[2] or row[1]) for row in rows),
            ),
        )

    @staticmethod
    def _request_payload(call: LlmCall) -> dict:
        if call.request is None:
            raw = "".join(record_data_text(record) for record in call.write_records)[:4096]
            return {"raw": raw}
        return {
            "method": call.request.method,
            "path": call.request.path,
            "headers": call.request.headers,
            "body": call.request.body_json
            if call.request.body_json is not None
            else call.request.body_raw[:8192],
            "messages": call.request.messages,
            "tools": call.request.tools,
        }

    @staticmethod
    def _response_payload(call: LlmCall) -> dict:
        error = None
        if call.sse.error_type or call.sse.error_message:
            error = {"type": call.sse.error_type, "message": call.sse.error_message}
        return {
            "status_code": call.sse.status_code,
            "provider": call.sse.provider or call.provider,
            "model": call.sse.model,
            "message_id": call.sse.message_id,
            "stop_reason": call.sse.stop_reason,
            "text": call.sse.accumulated_text,
            "display_text": call.sse.response_text,
            "thinking": call.sse.accumulated_thinking or None,
            "tool_calls": [
                {
                    "id": tb.id, "name": tb.name, "input": tb.input,
                    "input_partial_json": tb.input_partial_json,
                    "input_parse_ok": tb.input_parse_ok, "index": tb.index,
                }
                for tb in call.tool_calls
            ],
            "usage": dict(call.sse.usage),
            "n_events": max(call.sse_event_count, len(call.sse.events)),
            "content_type": call.sse.content_type,
            "content_encoding": call.sse.content_encoding,
            "error": error,
            "decode_error": call.sse.decode_error,
        }

    @staticmethod
    def _response_failed(call: LlmCall) -> bool:
        return bool(
            call.sse.error_type
            or call.sse.error_message
            or call.sse.decode_error
            or (call.sse.status_code and call.sse.status_code >= 400)
        )

    @staticmethod
    def _response_summary(call: LlmCall) -> str:
        if call.sse.error_message:
            prefix = f"{call.sse.error_type}: " if call.sse.error_type else ""
            return f"{prefix}{call.sse.error_message}".strip()
        if call.sse.decode_error:
            return f"decode error: {call.sse.decode_error}"
        return (call.sse.response_text or "").strip()

    def write_props(self, props: Iterable[dict]) -> None:
        cur = self.conn.cursor()
        for rec in props:
            shaped = privacy.shape_prop(rec, self.payload_mode)
            audit_id = self._key(
                "prop", rec.get("event_id"), rec.get("rule"), rec.get("timestamp_ns"),
                rec.get("pid"), rec.get("tid"),
            )
            row = prop_to_audit(shaped, audit_id)
            cur.execute(
                """INSERT OR REPLACE INTO audit_events (
                    id, capture_id, chain_id, timestamp_ms, audit_type, pid, comm,
                    subject, action, target, status, summary, details_json
                  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    row.id, self.capture_id, rec.get("chain_id") or None,
                    self._ms(rec.get("timestamp_ns")), row.audit_type, row.pid, row.comm,
                    row.subject, row.action, row.target, row.status, row.summary,
                    json.dumps(row.details, ensure_ascii=False),
                ),
            )
        self.conn.commit()

    def write_unattached(self, recs: Iterable[dict]) -> None:
        """Keep TLS chunks that matched no chain, for triage."""
        cur = self.conn.cursor()
        for rec in recs:
            ts_ns = rec.get("timestamp_ns") or 0
            details = privacy.shape_raw_tls(rec, self.payload_mode)
            cur.execute(
                """INSERT OR REPLACE INTO audit_events (
                    id, capture_id, chain_id, timestamp_ms, audit_type, pid, comm,
                    subject, action, target, status, summary, details_json
                  ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    self._key("unatt", rec.get("event_id"), ts_ns, rec.get("function"),
                              rec.get("pid"), rec.get("tid")),
                    self.capture_id, self._ms(ts_ns), "unattached_chunk",
                    rec.get("pid"), rec.get("comm"),
                    f"{rec.get('comm')}({rec.get('pid')}/{rec.get('tid')})",
                    rec.get("function"), None, rec.get("cls_name"),
                    f"len={rec.get('len')} cls={rec.get('cls_name')}",
                    json.dumps(details, ensure_ascii=False),
                ),
            )
        self.conn.commit()

    def derive_process_nodes(self, props: Iterable[dict]) -> None:
        """Best-effort process_nodes from PROP records that mention pid/ppid/exe.

        Linux task->comm is per thread, and worker threads (e.g. libuv-worker)
        share their process's pid, so the comm seen on the main thread
        (tid == pid) wins, latest first so a post-exec name replaces the old one.
        """
        cur = self.conn.cursor()
        seen: dict[int, dict[str, Any]] = {}
        for rec in props:
            pid = rec.get("pid")
            if pid is None:
                continue
            tid = rec.get("tid")
            comm = rec.get("comm")
            ts = rec.get("timestamp_ns") or 0
            ts_ms = self._ms(ts)
            entry = seen.setdefault(
                pid, {"thread_comms": set(), "main_comm_ts": -1, "any_comm_ts": -1}
            )
            ppid = rec.get("ppid")
            if ppid is not None and ppid > 0 and ppid != pid:
                entry["ppid"] = ppid
            if rec.get("exe_path"):
                entry["command"] = rec["exe_path"]
            if rec.get("cmdline"):
                cmd = rec["cmdline"]
                entry["argv"] = [p for p in cmd.split("\x00") if p] if "\x00" in cmd else [cmd]
            if comm:
                entry["thread_comms"].add(comm)
                if tid == pid and ts > entry["main_comm_ts"]:
                    entry["comm"] = comm
                    entry["main_comm_ts"] = ts
                elif "comm" not in entry and ts > entry["any_comm_ts"]:
                    entry["comm"] = comm
                    entry["any_comm_ts"] = ts
            if ts_ms and ("start" not in entry or ts_ms < entry["start"]):
                entry["start"] = ts_ms
        for pid, e in seen.items():
            argv = privacy.shape_argv(e.get("argv") or [], self.payload_mode)
            thread_comms = sorted(e["thread_comms"])
            cur.execute(
                """INSERT INTO process_nodes (
                    id, capture_id, pid, ppid, root_pid, start_timestamp_ms, end_timestamp_ms,
                    comm, command, argv_json, cwd, exit_code, status,
                    attributes_json, view_source, confidence
                  ) VALUES (?, ?, ?, ?, NULL, ?, NULL, ?, ?, ?, NULL, NULL, NULL, ?, ?, ?)
                  ON CONFLICT(id) DO UPDATE SET
                    ppid = COALESCE(excluded.ppid, ppid),
                    comm = COALESCE(excluded.comm, comm),
                    command = COALESCE(excluded.command, command),
                    argv_json = CASE WHEN excluded.argv_json != '[]' THEN excluded.argv_json ELSE argv_json END,
                    attributes_json = CASE
                      WHEN excluded.attributes_json != '{}' THEN excluded.attributes_json
                      ELSE attributes_json
                    END,
                    start_timestamp_ms = MIN(COALESCE(start_timestamp_ms, excluded.start_timestamp_ms),
                                             COALESCE(excluded.start_timestamp_ms, start_timestamp_ms))""",
                (
                    self._key("proc", pid), self.capture_id, pid, e.get("ppid"), e.get("start"),
                    e.get("comm"),
                    privacy.shape_command(e.get("command"), self.payload_mode),
                    json.dumps(argv, ensure_ascii=False),
                    json.dumps({"thread_comms": thread_comms}, ensure_ascii=False)
                    if thread_comms else "{}",
                    "agentloupe", 0.7,
                ),
            )
        self.conn.commit()


def _process_alive(pid: object) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True
