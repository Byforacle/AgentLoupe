"""P0-5: captures never overwrite each other, and live ingestion matches offline."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from agentloupe.contracts import SCHEMA_VERSION
from api.models import PropGraphResponse, SnapshotResponse
from api.snapshot_builder import build_prop_graph, build_snapshot, list_captures
from consumer import privacy
from consumer.ingest import ingest, split_sessions
from consumer.live import LiveIngestor, NoiseFilter
from consumer.storage import LEGACY_CAPTURE_ID, Store

from fixtures import call_records, session_record


def _ingest(db: Path, records: list[dict], mode: str = privacy.FULL) -> list[dict]:
    store = Store(db, payload_mode=mode)
    try:
        return ingest(store, records, source="test")
    finally:
        store.close()


class CaptureIsolationTests(unittest.TestCase):
    def test_two_runs_with_the_same_chain_id_keep_two_calls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "a.db"
            first = _ingest(db, [session_record("run-1"), *call_records(chain_id=1, model="model-a")])
            second = _ingest(db, [session_record("run-2"), *call_records(chain_id=1, model="model-b")])

            self.assertNotEqual(first[0]["capture_id"], second[0]["capture_id"])
            conn = sqlite3.connect(db)
            models = sorted(row[0] for row in conn.execute("SELECT model FROM llm_calls"))
            per_capture = conn.execute(
                "SELECT capture_id, COUNT(*) FROM llm_calls GROUP BY capture_id"
            ).fetchall()
            conn.close()
            self.assertEqual(models, ["model-a", "model-b"])
            self.assertEqual(len(per_capture), 2)

    def test_concatenated_runs_in_one_file_become_separate_captures(self) -> None:
        records = [
            session_record("run-1"), *call_records(chain_id=1, model="model-a"),
            session_record("run-2"), *call_records(chain_id=1, model="model-b"),
        ]
        self.assertEqual(len(split_sessions(records)), 2)
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "a.db"
            results = _ingest(db, records)
            self.assertEqual([r["llm_calls"] for r in results], [1, 1])
            for result, model in zip(results, ("model-a", "model-b")):
                snapshot = build_snapshot(db, capture_id=result["capture_id"])
                self.assertEqual(snapshot["summary"]["llm_calls"], 1)
                self.assertEqual(snapshot["token_summary"][0]["group"], model)

    def test_tool_prop_and_process_rows_are_scoped_to_their_capture(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "a.db"
            a = _ingest(db, [session_record("run-1"), *call_records(chain_id=1)])[0]["capture_id"]
            b = _ingest(db, [session_record("run-2"), *call_records(chain_id=1)])[0]["capture_id"]
            for capture_id in (a, b):
                snapshot = build_snapshot(db, capture_id=capture_id)
                self.assertEqual(len(snapshot["tool_calls"]), 1)
                self.assertEqual(len(snapshot["process_nodes"]), 1)
                props = [e for e in snapshot["audit_events"] if e["audit_type"].startswith("prop_")]
                self.assertEqual(len(props), 2)
                graph = build_prop_graph(db, capture_id=capture_id)
                self.assertEqual(graph["capture_id"], capture_id)

    def test_unknown_capture_is_reported_as_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "a.db"
            _ingest(db, call_records())
            self.assertIsNone(build_snapshot(db, capture_id="cap-missing"))
            self.assertIsNone(build_prop_graph(db, capture_id="cap-missing"))

    def test_session_clock_maps_kernel_time_to_wall_time(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "a.db"
            _ingest(db, [session_record(), *call_records()])
            snapshot = build_snapshot(db)
            prompt = next(e for e in snapshot["audit_events"] if e["audit_type"] == "llm_prompt")
            # realtime_ns - monotonic_ns = 1.8e18 ns, so timestamps are epoch ms.
            self.assertGreater(prompt["timestamp_ms"], 1_700_000_000_000)

    def test_captures_listing_and_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "a.db"
            first = _ingest(db, [session_record("r1"), *call_records()])[0]["capture_id"]
            second = _ingest(db, [session_record("r2"), *call_records()])[0]["capture_id"]
            self.assertEqual({c["id"] for c in list_captures(db)}, {first, second})

            store = Store(db)
            self.assertTrue(store.delete_capture(first))
            store.close()
            self.assertEqual([c["id"] for c in list_captures(db)], [second])
            self.assertEqual(build_snapshot(db, capture_id=second)["summary"]["llm_calls"], 1)
            conn = sqlite3.connect(db)
            leftovers = conn.execute(
                "SELECT COUNT(*) FROM audit_events WHERE capture_id = ?", (first,)
            ).fetchone()[0]
            conn.close()
            self.assertEqual(leftovers, 0)

    def test_prune_removes_only_old_finished_captures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "a.db"
            old = _ingest(db, call_records())[0]["capture_id"]
            new = _ingest(db, call_records())[0]["capture_id"]
            store = Store(db)
            store.conn.execute("UPDATE captures SET started_at_ms = 1000 WHERE id = ?", (old,))
            store.begin_capture("live")
            store.conn.execute("UPDATE captures SET started_at_ms = 1000 WHERE id = ?", (store.capture_id,))
            store.conn.commit()
            running = store.capture_id
            self.assertEqual(store.prune(1), [old])
            remaining = {c["id"] for c in store.list_captures()}
            store.close()
            self.assertEqual(remaining, {new, running})


class LegacyMigrationTests(unittest.TestCase):
    def _legacy_db(self, path: Path) -> None:
        conn = sqlite3.connect(path)
        conn.executescript(
            """
            CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL,
              applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            INSERT INTO schema_migrations (version, name) VALUES (2, 'x'), (3, 'y');
            CREATE TABLE llm_calls (id TEXT PRIMARY KEY, start_timestamp_ms INTEGER NOT NULL,
              end_timestamp_ms INTEGER, pid INTEGER, comm TEXT, provider TEXT, model TEXT,
              host TEXT, path TEXT, status_code INTEGER, request_body_json TEXT,
              response_body_json TEXT, view_source TEXT, confidence REAL);
            INSERT INTO llm_calls (id, start_timestamp_ms, model) VALUES ('old-call', 5, 'legacy-model');
            CREATE TABLE process_nodes (id TEXT PRIMARY KEY, pid INTEGER NOT NULL, ppid INTEGER,
              root_pid INTEGER, start_timestamp_ms INTEGER, end_timestamp_ms INTEGER, comm TEXT,
              command TEXT, argv_json TEXT NOT NULL DEFAULT '[]', cwd TEXT, exit_code INTEGER,
              status TEXT, view_source TEXT NOT NULL, confidence REAL);
            INSERT INTO process_nodes (id, pid, status, view_source)
              VALUES ('proc-1', 1, '{"thread_comms":["node"]}', 'agentloupe');
            """
        )
        conn.execute("DELETE FROM schema_migrations WHERE version = 2")
        conn.commit()
        conn.close()

    def test_pre_capture_database_keeps_its_rows_in_a_legacy_capture(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "legacy.db"
            self._legacy_db(db)
            Store(db).close()

            captures = list_captures(db)
            self.assertEqual([c["id"] for c in captures], [LEGACY_CAPTURE_ID])
            snapshot = build_snapshot(db, capture_id=LEGACY_CAPTURE_ID)
            self.assertEqual(snapshot["summary"]["llm_calls"], 1)
            process = snapshot["process_nodes"][0]
            self.assertIsNone(process["status"])
            self.assertEqual(process["attributes"]["thread_comms"], ["node"])
            self.assertEqual(snapshot["schema_version"], SCHEMA_VERSION)

            # New captures land beside the legacy one instead of replacing it.
            _ingest(db, [session_record(), *call_records(chain_id=1)])
            conn = sqlite3.connect(db)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM llm_calls").fetchone()[0], 2)
            conn.close()

    def test_migration_is_recorded_once(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "schema.db"
            Store(db).close()
            Store(db).close()
            conn = sqlite3.connect(db)
            names = conn.execute(
                "SELECT name FROM schema_migrations WHERE version = ?", (SCHEMA_VERSION,)
            ).fetchall()
            conn.close()
            self.assertEqual(names, [("capture_ids",)])


class LiveIngestTests(unittest.TestCase):
    def test_live_ingest_matches_offline_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            offline_db, live_db = Path(td) / "offline.db", Path(td) / "live.db"
            records = [session_record(), *call_records()]
            _ingest(offline_db, records, privacy.METADATA)

            store = Store(live_db, payload_mode=privacy.METADATA)
            store.begin_capture("live")
            live = LiveIngestor(store, NoiseFilter())
            live.ingest_records(records[:2])
            live.ingest_records(records[2:])
            live.persist()
            store.close()

            offline, realtime = build_snapshot(offline_db), build_snapshot(live_db)
            for key in ("llm_calls", "token_usage_rows", "tool_calls"):
                self.assertEqual(offline["summary"][key], realtime["summary"][key])
            self.assertEqual(len(offline["process_nodes"]), len(realtime["process_nodes"]))
            strip = lambda rows: [{k: v for k, v in r.items()} for r in rows]
            self.assertEqual(strip(offline["network_targets"]), strip(realtime["network_targets"]))

    def test_network_aggregate_is_idempotent_across_flushes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "live.db"
            store = Store(db)
            store.begin_capture("live")
            live = LiveIngestor(store, NoiseFilter())
            for record in call_records():
                live.ingest_records([record])
            live.persist()
            store.close()
            targets = build_snapshot(db)["network_targets"]
            self.assertEqual([(t["count"], t["error_count"]) for t in targets], [(1, 0)])

    def test_excluded_pid_is_dropped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "live.db"
            records = call_records()
            records.append({**records[-1], "event_id": 99, "pid": 999, "tid": 999, "det_pid": 999})
            store = Store(db)
            store.begin_capture("live")
            live = LiveIngestor(store, NoiseFilter(excluded_pids={999}))
            ingested, dropped = live.ingest_records(records)
            live.persist()
            store.close()
            self.assertEqual((ingested, dropped), (4, 1))
            self.assertTrue(all(e.get("pid") != 999 for e in build_snapshot(db)["audit_events"]))

    def test_second_session_header_starts_a_new_capture(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "live.db"
            store = Store(db)
            store.begin_capture("live")
            live = LiveIngestor(store, NoiseFilter())
            live.ingest_records([session_record("run-1"), *call_records(chain_id=1, model="a")])
            live.ingest_records([session_record("run-2"), *call_records(chain_id=1, model="b")])
            live.persist()
            store.close()
            captures = list_captures(db)
            self.assertEqual(len(captures), 2)
            self.assertEqual(sorted(c["llm_calls"] for c in captures), [1, 1])

    def test_completed_call_releases_raw_chunks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "live.db"
            store = Store(db, payload_mode=privacy.FULL)
            store.begin_capture("live")
            live = LiveIngestor(store, NoiseFilter())
            live.ingest_records(call_records()[:2])
            before = build_snapshot(db)
            call = live.grouper.calls[7]
            self.assertTrue(call.sse.closed)
            self.assertEqual((call.write_records, call.read_records), ([], []))
            live.ingest_records(call_records()[2:])
            live.persist()
            store.close()
            after = build_snapshot(db)
            pick = lambda snap: next(e for e in snap["audit_events"] if e["audit_type"] == "llm_response")
            self.assertEqual(pick(before)["details"]["response"], pick(after)["details"]["response"])

    def test_snapshot_limit_and_window(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "events.db"
            store = Store(db)
            capture_id = store.begin_capture("live")
            for index in range(1, 5):
                store.conn.execute(
                    "INSERT INTO audit_events (id, capture_id, timestamp_ms, audit_type, details_json)"
                    " VALUES (?, ?, ?, 'test', '{}')",
                    (f"event-{index}", capture_id, index * 1000),
                )
            store.conn.commit()
            store.close()
            ids = lambda snap: [e["id"] for e in snap["audit_events"]]
            self.assertEqual(ids(build_snapshot(db, audit_limit=2)), ["event-3", "event-4"])
            self.assertEqual(ids(build_snapshot(db, audit_since_ms=3000)), ["event-3", "event-4"])

    def test_snapshot_matches_response_contract(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "contract.db"
            _ingest(db, [session_record(), *call_records()])
            model = SnapshotResponse.model_validate(build_snapshot(db))
            self.assertEqual(model.schema_version, SCHEMA_VERSION)
            self.assertEqual(model.network_targets[0].count, 1)
            self.assertIsNotNone(model.capture)
            graph = PropGraphResponse.model_validate(build_prop_graph(db))
            self.assertEqual(graph.summary.edge_count, 2)


if __name__ == "__main__":
    unittest.main()
