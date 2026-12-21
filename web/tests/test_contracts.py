from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from agentloupe.cli import cli as public_cli
from consumer.main import cli as module_cli
from consumer.storage import Store

_REPO_ROOT = Path(__file__).resolve().parents[2]


class ApiContractTests(unittest.TestCase):
    def test_snapshot_operation_parameters_and_model(self) -> None:
        from api.server import build_app

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "contract.db"
            Store(db).close()
            operation = build_app(db, token=None).openapi()["paths"]["/api/v1/snapshot"]["get"]
            parameters = {item["name"] for item in operation["parameters"]}
            self.assertEqual(parameters, {"capture_id", "audit_limit", "audit_since_ms"})
            schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
            self.assertTrue(schema["$ref"].endswith("/SnapshotResponse"))

    def test_public_entry_point_is_the_module_cli(self) -> None:
        self.assertIs(public_cli, module_cli)


class CollectorSourceContractTests(unittest.TestCase):
    def test_all_bpf_outputs_are_drop_accounted(self) -> None:
        source = (_REPO_ROOT / "bpf" / "agentloupe.bpf.c").read_text()
        stats_header = (_REPO_ROOT / "bpf" / "collector_stats.bpf.h").read_text()
        self.assertNotIn("bpf_perf_event_output(", source)
        self.assertEqual(stats_header.count("bpf_perf_event_output("), 1)
        self.assertEqual(source.count("bpf_ringbuf_reserve("), 1)
        self.assertEqual(source.count("count_collector_stat(COLLECTOR_STAT_RINGBUF_DROPPED)"), 1)

    def test_collector_headers_are_build_inputs(self) -> None:
        makefile = (_REPO_ROOT / "Makefile").read_text()
        for name in ("agentloupe.h", "collector_stats.bpf.h", "collector_stats.h", "proc_util.h"):
            self.assertIn(name, makefile)

    def test_every_source_file_declares_its_license(self) -> None:
        for path in sorted((_REPO_ROOT / "bpf").iterdir()):
            head = path.read_text().splitlines()[0]
            self.assertIn("SPDX-License-Identifier:", head, path.name)


if __name__ == "__main__":
    unittest.main()
