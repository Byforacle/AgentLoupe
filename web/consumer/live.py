"""Run the collector and ingest its output into SQLite in real time."""
from __future__ import annotations

import os
import select
import signal
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import IO, Optional

from .chain_grouper import ChainGrouper
from .event_order import sort_records
from .ingest import is_session
from .record_decoder import decode_record
from .storage import Store


_STATS_PREFIX = "AGENTLOUPE_STATS "
_READY_PREFIX = "AGENTLOUPE_READY"
_STAT_KEYS = ("ringbuf_dropped", "perf_output_failed", "perf_buffer_lost")


def _as_int(value: object) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _parse_collector_stats(line: str) -> Optional[dict[str, int]]:
    if not line.startswith(_STATS_PREFIX):
        return None
    parsed: dict[str, int] = {}
    for item in line[len(_STATS_PREFIX):].split():
        key, separator, raw_value = item.partition("=")
        if not separator or key not in _STAT_KEYS:
            continue
        try:
            value = int(raw_value)
        except ValueError:
            return None
        if value < 0:
            return None
        parsed[key] = value
    if any(key not in parsed for key in _STAT_KEYS):
        return None
    return parsed


@dataclass
class CaptureScope:
    """What the collector may capture TLS plaintext from."""

    mode: str                      # tree | pid | uid | system
    pid: Optional[int] = None
    uid: Optional[int] = None

    def collector_args(self) -> list[str]:
        if self.mode == "tree":
            return ["--target-tree", str(self.pid)]
        if self.mode == "pid":
            return ["--pid", str(self.pid)]
        if self.mode == "uid":
            return ["--uid", str(self.uid)]
        if self.mode == "system":
            return ["--system-wide"]
        raise ValueError(f"unknown capture scope: {self.mode}")

    def describe(self) -> str:
        if self.mode == "tree":
            return f"process {self.pid} and every process it starts"
        if self.mode == "pid":
            return f"process {self.pid}"
        if self.mode == "uid":
            return f"every process of user {self.uid}"
        return "EVERY process on this host"

    def as_dict(self) -> dict:
        out: dict = {"mode": self.mode}
        if self.pid is not None:
            out["pid"] = self.pid
        if self.uid is not None:
            out["uid"] = self.uid
        return out


@dataclass
class CollectorConfig:
    collector: str
    scope: CaptureScope
    binary_paths: list[str] = field(default_factory=list)
    openssl: bool = True
    net_prop: str = "state"
    prop: bool = True
    comm: Optional[str] = None
    exclude_pids: set[int] = field(default_factory=set)
    exclude_comms: set[str] = field(default_factory=set)
    sudo: bool = False

    def command(self) -> list[str]:
        cmd = ["sudo", "-n"] if self.sudo else []
        cmd += [self.collector, *self.scope.collector_args(), "--net-prop", self.net_prop]
        if not self.openssl:
            cmd.append("--no-openssl")
        if not self.prop:
            cmd.append("--no-prop")
        for path in self.binary_paths:
            cmd += ["--binary-path", path]
        if self.comm:
            cmd += ["--comm", self.comm]
        for pid in sorted(self.exclude_pids):
            cmd += ["--exclude-pid", str(pid)]
        return cmd


@dataclass
class NoiseFilter:
    excluded_pids: set[int] = field(default_factory=set)
    excluded_comms: set[str] = field(default_factory=set)

    def keep(self, record: dict) -> bool:
        for key in ("pid", "tid", "ppid", "ptid", "det_pid", "related_det_pid"):
            pid = _as_int(record.get(key))
            if pid is not None and pid in self.excluded_pids:
                return False
        comm = record.get("comm")
        if isinstance(comm, str) and comm in self.excluded_comms:
            return False
        return True


class LiveState:
    """Thread-safe status shared by the collector threads and the API."""

    def __init__(self, *, capture_id: str, scope: CaptureScope, payload_mode: str) -> None:
        self._lock = threading.Lock()
        self._state = {
            "live": True,
            "sequence": 0,
            "revision": 0,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "capture_id": capture_id,
            "scope": scope.as_dict(),
            "scope_text": scope.describe(),
            "payload_mode": payload_mode,
            "collector_pid": None,
            "collector_running": False,
            "collector_ready": False,
            "collector_exit_code": None,
            "tls_targets": [],
            "records_seen": 0,
            "records_ingested": 0,
            "records_dropped": 0,
            "last_ingest_at": None,
            "last_error": None,
            "last_stderr": None,
            "collector_stats": {
                "ringbuf_dropped": 0,
                "perf_output_failed": 0,
                "perf_buffer_lost": 0,
                "capture_incomplete": False,
            },
        }

    def snapshot(self) -> dict:
        with self._lock:
            return dict(self._state)

    def _update(self, **changes: object) -> None:
        with self._lock:
            self._state["sequence"] += 1
            self._state.update(changes)

    def collector_started(self, pid: int) -> None:
        self._update(collector_pid=pid, collector_running=True, collector_exit_code=None)

    def collector_ready(self) -> None:
        self._update(collector_ready=True)

    def collector_exited(self, code: Optional[int]) -> None:
        self._update(collector_running=False, collector_exit_code=code)

    def note_session(self, record: dict) -> None:
        self._update(tls_targets=list(record.get("tls_targets") or []))

    def note_batch(self, *, seen: int, ingested: int, dropped: int) -> None:
        if seen == 0 and ingested == 0 and dropped == 0:
            return
        with self._lock:
            self._state["sequence"] += 1
            self._state["records_seen"] += seen
            self._state["records_ingested"] += ingested
            self._state["records_dropped"] += dropped
            if ingested:
                self._state["revision"] += 1
                self._state["last_ingest_at"] = datetime.now(timezone.utc).isoformat()

    def note_error(self, message: str) -> None:
        self._update(last_error=message[-1000:])

    def note_stderr(self, message: str) -> None:
        self._update(last_stderr=message[-1000:])

    def note_collector_stats(self, stats: dict[str, int]) -> None:
        normalized: dict[str, object] = {key: max(0, int(stats.get(key, 0))) for key in _STAT_KEYS}
        normalized["capture_incomplete"] = any(normalized.values())
        with self._lock:
            if self._state["collector_stats"] == normalized:
                return
            self._state["sequence"] += 1
            self._state["collector_stats"] = normalized


class LiveIngestor:
    """Feeds decoded collector records into one capture of a Store."""

    def __init__(self, store: Store, noise_filter: NoiseFilter, state: Optional[LiveState] = None) -> None:
        self.grouper = ChainGrouper()
        self.store = store
        self.noise_filter = noise_filter
        self.state = state
        self._written_prop_count = 0
        self._written_unattached_count = 0

    def ingest_records(self, records: list[dict]) -> tuple[int, int]:
        accepted: list[dict] = []
        dropped = 0
        for rec in records:
            if is_session(rec):
                self._start_session(rec)
            elif self.noise_filter.keep(rec):
                accepted.append(rec)
            else:
                dropped += 1
        if not accepted:
            return 0, dropped
        ordered, _ = sort_records(accepted)
        self.grouper.process(ordered)
        self.persist()
        return len(accepted), dropped

    def _start_session(self, record: dict) -> None:
        # One collector run per capture: a second SESSION header means the
        # collector restarted, and its chain ids start over.
        if self.store.clock_offset_ns is not None or self._written_prop_count:
            self.persist()
            self.store.end_capture("complete")
            self.store.begin_capture("live", scope=record.get("scope"))
            self.grouper = ChainGrouper()
            self._written_prop_count = 0
            self._written_unattached_count = 0
        self.store.note_session(record)
        if self.state is not None:
            self.state.note_session(record)

    def persist(self) -> None:
        dirty = self.grouper.dirty_chain_ids()
        if dirty:
            self.store.write_calls(self.grouper.finalize(dirty))
            self.grouper.mark_persisted(dirty)
            self.grouper.compact_persisted(dirty)
        new_props = self.grouper.prop_events[self._written_prop_count:]
        if new_props:
            self.store.derive_process_nodes(new_props)
            self.store.write_props(new_props)
            self._written_prop_count = len(self.grouper.prop_events)
        new_unattached = self.grouper.unattached_reads[self._written_unattached_count:]
        if new_unattached:
            self.store.write_unattached(new_unattached)
            self._written_unattached_count = len(self.grouper.unattached_reads)


class LiveRunner:
    """Owns the collector process and the threads that read its output."""

    def __init__(
        self,
        *,
        store: Store,
        config: CollectorConfig,
        flush_ms: int = 500,
        log: Optional[IO[str]] = None,
        own_process_group: bool = False,
    ) -> None:
        self.store = store
        self.config = config
        self.config.exclude_pids.add(os.getpid())
        self.flush_interval = max(flush_ms, 50) / 1000.0
        self.log = log if log is not None else sys.stderr
        self.own_process_group = own_process_group
        self.state = LiveState(
            capture_id=store.capture_id, scope=config.scope, payload_mode=store.payload_mode
        )
        self.proc: Optional[subprocess.Popen[str]] = None
        self._ready = threading.Event()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._store_lock = threading.Lock()

    def start(self) -> None:
        cmd = self.config.command()
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            # A collector in its own process group does not receive the
            # terminal's Ctrl-C meant for a recorded interactive command.
            process_group=0 if self.own_process_group else None,
        )
        self.state.collector_started(self.proc.pid)
        self._threads = [
            threading.Thread(target=self._read_stdout, name="collector-stdout", daemon=True),
            threading.Thread(target=self._read_stderr, name="collector-stderr", daemon=True),
            threading.Thread(target=self._wait_for_exit, name="collector-wait", daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    def wait_ready(self, timeout: float) -> bool:
        """True once probes are attached; False on timeout or collector exit."""
        self._ready.wait(timeout)
        return self._ready.is_set() and self.state.snapshot()["collector_ready"]

    def stop(self) -> None:
        self._stop.set()
        proc = self.proc
        if proc and proc.poll() is None:
            try:
                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            except ProcessLookupError:
                pass
        for thread in self._threads:
            thread.join(timeout=5)

    def _read_stdout(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        stream = self.proc.stdout
        pending: list[dict] = []
        ingestor = LiveIngestor(
            self.store,
            NoiseFilter(set(self.config.exclude_pids), set(self.config.exclude_comms)),
            self.state,
        )

        def flush() -> None:
            nonlocal pending
            if not pending:
                return
            batch, pending = pending, []
            try:
                with self._store_lock:
                    ingested, dropped = ingestor.ingest_records(batch)
                self.state.note_batch(seen=len(batch), ingested=ingested, dropped=dropped)
            except Exception as exc:  # pragma: no cover - keep the live loop alive
                self.state.note_error(f"ingest failed: {exc}")

        try:
            while True:
                ready, _, _ = select.select([stream], [], [], self.flush_interval)
                if not ready:
                    flush()
                    if self._stop.is_set() and self.proc.poll() is not None:
                        break
                    continue
                raw = stream.readline()
                if raw == "":
                    break
                line = raw.strip()
                if not line:
                    continue
                try:
                    pending.append(decode_record(line))
                except ValueError as exc:
                    self.state.note_batch(seen=1, ingested=0, dropped=1)
                    self.state.note_error(f"skipped malformed collector line: {exc}")
                if len(pending) >= 2000:
                    flush()
            flush()
        finally:
            try:
                with self._store_lock:
                    ingestor.persist()
            except Exception as exc:  # pragma: no cover - shutdown guard
                self.state.note_error(f"final ingest failed: {exc}")

    def _read_stderr(self) -> None:
        assert self.proc is not None and self.proc.stderr is not None
        for raw in self.proc.stderr:
            line = raw.strip()
            if not line:
                continue
            stats = _parse_collector_stats(line)
            if stats is not None:
                self.state.note_collector_stats(stats)
            elif line.startswith(_READY_PREFIX):
                self.state.collector_ready()
                self._ready.set()
            else:
                self.state.note_stderr(line)
                if not line.startswith("libbpf:"):
                    print(f"collector: {line}", file=self.log, flush=True)

    def _wait_for_exit(self) -> None:
        assert self.proc is not None
        code = self.proc.wait()
        self.state.collector_exited(code)
        self._ready.set()   # unblock wait_ready() if the collector died early
        if code not in (0, -signal.SIGINT) and not self._stop.is_set():
            self.state.note_error(f"collector exited with code {code}")

