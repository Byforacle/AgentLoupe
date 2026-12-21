"""P0-2: capture scope is explicit and defaults to the recorded command tree."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from consumer.live import CaptureScope, CollectorConfig, LiveState, NoiseFilter, _parse_collector_stats
from consumer.main import _live_scope, build_parser, cli
from consumer.targets import command_executable, tls_binaries_for

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _parse(*argv: str):
    return build_parser().parse_args(list(argv))


class CollectorCommandTests(unittest.TestCase):
    def test_record_scope_is_the_command_tree_only(self) -> None:
        config = CollectorConfig(collector="/opt/agentloupe-collector",
                                 scope=CaptureScope("tree", pid=4242))
        command = config.command()
        self.assertEqual(command[:3], ["/opt/agentloupe-collector", "--target-tree", "4242"])
        self.assertNotIn("--system-wide", command)
        self.assertNotIn("/usr/bin/node", command)
        self.assertNotIn("sudo", command)

    def test_sudo_and_filters_are_passed_through(self) -> None:
        config = CollectorConfig(
            collector="./agentloupe-collector", scope=CaptureScope("uid", uid=1000),
            binary_paths=["/usr/bin/node"], openssl=False, prop=False, net_prop="off",
            exclude_pids={9, 3}, sudo=True,
        )
        self.assertEqual(config.command(), [
            "sudo", "-n", "./agentloupe-collector", "--uid", "1000", "--net-prop", "off",
            "--no-openssl", "--no-prop", "--binary-path", "/usr/bin/node",
            "--exclude-pid", "3", "--exclude-pid", "9",
        ])

    def test_system_scope_is_only_produced_on_request(self) -> None:
        self.assertEqual(CaptureScope("system").collector_args(), ["--system-wide"])
        self.assertIn("EVERY", CaptureScope("system").describe())


class LiveScopeTests(unittest.TestCase):
    def test_live_without_scope_refuses_to_start(self) -> None:
        with patch("sys.stderr") as stderr:
            self.assertEqual(cli(["live", "--db", os.devnull]), 2)
        written = "".join(call.args[0] for call in stderr.write.call_args_list)
        self.assertIn("needs a scope", written)

    def test_system_wide_requires_confirmation(self) -> None:
        with patch("sys.stdin.isatty", return_value=False), patch("sys.stderr"):
            self.assertEqual(cli(["live", "--system-wide", "--db", os.devnull]), 2)

    def test_scopes_are_exclusive(self) -> None:
        with patch("sys.stderr"):
            self.assertEqual(cli(["live", "--pid", "1", "--uid", "0"]), 2)

    @unittest.skipUnless(Path("/proc/self").exists(), "needs /proc")
    def test_pid_scope_follows_the_process_tree(self) -> None:
        scope, _ = _live_scope(_parse("live", "--pid", str(os.getpid())))
        self.assertEqual((scope.mode, scope.pid), ("tree", os.getpid()))

    def test_claude_alone_is_limited_to_the_invoking_user(self) -> None:
        with patch("consumer.main._resolve_claude_binary", return_value="/opt/claude"):
            scope, binaries = _live_scope(_parse("live", "--claude"))
        self.assertEqual(scope.mode, "uid")
        self.assertEqual(scope.uid, int(os.environ.get("SUDO_UID", os.getuid())))
        self.assertEqual(binaries, ["/opt/claude"])

    def test_record_needs_a_command(self) -> None:
        with patch("sys.stderr"):
            self.assertEqual(cli(["record", "--"]), 2)
            self.assertEqual(cli(["record", "--", "no-such-command-xyz"]), 2)


class TlsTargetTests(unittest.TestCase):
    def test_script_interpreter_with_tls_code_is_selected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bindir = Path(td)
            runtime = bindir / "fakenode"
            runtime.write_bytes(b"\x7fELF" + b"\0" * 60 + b"SSL_write\x00")
            runtime.chmod(0o755)
            plain = bindir / "plainelf"
            plain.write_bytes(b"\x7fELF" + b"\0" * 60)
            plain.chmod(0o755)
            script = bindir / "agent"
            script.write_text("#!/usr/bin/env fakenode\nconsole.log(1)\n")
            script.chmod(0o755)
            with patch.dict(os.environ, {"PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}"}):
                self.assertEqual(command_executable("agent"), runtime.resolve())
                self.assertEqual(tls_binaries_for("agent"), [str(runtime.resolve())])
                self.assertEqual(tls_binaries_for("plainelf"), [])


class CollectorStatusTests(unittest.TestCase):
    def test_drop_counters_are_parsed_and_exposed(self) -> None:
        parsed = _parse_collector_stats(
            "AGENTLOUPE_STATS ringbuf_dropped=2 perf_output_failed=3 perf_buffer_lost=4"
        )
        self.assertEqual(parsed, {"ringbuf_dropped": 2, "perf_output_failed": 3, "perf_buffer_lost": 4})
        state = LiveState(capture_id="cap-x", scope=CaptureScope("tree", pid=1), payload_mode="metadata")
        state.note_collector_stats(parsed or {})
        snapshot = state.snapshot()
        self.assertTrue(snapshot["collector_stats"]["capture_incomplete"])
        self.assertEqual(snapshot["scope"], {"mode": "tree", "pid": 1})
        self.assertIn("process 1", snapshot["scope_text"])

    def test_excluded_comm_is_an_exact_record_filter(self) -> None:
        noise = NoiseFilter(excluded_comms={"node"})
        self.assertFalse(noise.keep({"comm": "node", "pid": 10}))
        self.assertTrue(noise.keep({"comm": "node-worker", "pid": 11}))


class CollectorSourceTests(unittest.TestCase):
    """The kernel and user-space halves must both refuse an unscoped capture."""

    def test_bpf_defaults_to_no_capture(self) -> None:
        source = (_REPO_ROOT / "bpf" / "agentloupe.bpf.c").read_text()
        self.assertIn("const volatile __u32 scope_mode = SCOPE_NONE;", source)
        body = source[source.index("static __always_inline bool in_capture_scope"):]
        body = body[: body.index("\n}\n")]
        self.assertIn("default:\n        return false;", body)

    def test_collector_rejects_missing_scope(self) -> None:
        source = (_REPO_ROOT / "bpf" / "agentloupe.c").read_text()
        self.assertIn("refusing to capture without a scope", source)
        self.assertNotIn("find_pids_with_library", source)


if __name__ == "__main__":
    unittest.main()
