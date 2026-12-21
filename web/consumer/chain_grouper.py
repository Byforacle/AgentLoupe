"""Group agentloupe events into LLM call records.

Aggregation rules:

1. Primary key: positive `chain_id`. All WRITE/SEND records of one chain are
   concatenated by timestamp_ns into a single HTTP request; all READ/RECV
   records of the same chain are fed into one SSE accumulator regardless of
   their cls_name (RESPONSE / TOOL_CALL / UNKNOWN are all just per-chunk
   labels of the same SSE response stream).

2. Fallback for chain_id=0: keep a (pid, tid) -> active_chain_id map. A PROMPT
   WRITE registers the pending response immediately, so an unclassified HTTP
   header block can still be attached. Positive-chain READ chunks refresh the
   mapping, and subsequent chain_id=0 READ chunks on the same (pid, tid) within
   the active window get appended to that chain's accumulator. The window
   closes on:
     - SSE message_stop / error event seen,
     - same (pid, tid) sees a new PROMPT WRITE (retarget),
     - 60 seconds elapse since last activity.

3. Tool extraction is driven by normalized Anthropic/OpenAI SSE payloads, not
   by the per-chunk cls_name=TOOL_CALL label.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional

from .http_parser import ParsedRequest, parse_request
from .record_decoder import record_data_bytes
from .sse_assembler import SseAccumulator, ToolUseBlock


_FALLBACK_WINDOW_NS = 60 * 1_000_000_000  # 60 s, matches agentloupe PROMPT TTL


@dataclass
class LlmCall:
    chain_id: int
    pid: Optional[int] = None
    tid: Optional[int] = None
    comm: Optional[str] = None
    start_ts_ns: int = 0
    end_ts_ns: int = 0
    request: Optional[ParsedRequest] = None
    sse: SseAccumulator = field(default_factory=SseAccumulator)
    tool_calls: list[ToolUseBlock] = field(default_factory=list)
    write_records: list[dict] = field(default_factory=list)
    read_records: list[dict] = field(default_factory=list)
    write_record_count: int = 0
    read_record_count: int = 0
    first_read_ts_ns: int = 0
    last_read_ts_ns: int = 0
    sse_event_count: int = 0
    fallback_read_count: int = 0
    message_id: Optional[str] = None
    request_id: Optional[str] = None
    traceparent: Optional[str] = None

    @property
    def host(self) -> str:
        return self.request.host if self.request else ""

    @property
    def path(self) -> str:
        return self.request.path if self.request else ""

    @property
    def model(self) -> Optional[str]:
        return self.sse.model or (self.request.model if self.request else None)

    @property
    def provider(self) -> str:
        return self.request.provider if self.request else "unknown"


@dataclass
class _ActiveResponse:
    chain_id: int
    last_ts_ns: int


class ChainGrouper:
    """Two-pass aggregator.

    Pass 1: stream all records once in chronological order, dispatching writes
    and reads to per-chain accumulators with the (pid, tid) fallback rule.
    The CLI sorts raw agentloupe records before calling this because JSONL line
    order can be cross-CPU arrival order rather than kernel event order.

    Output: list of LlmCall, indexed by chain_id; PROP and unattached events
    are surfaced separately for the storage layer.
    """

    def __init__(self) -> None:
        self.calls: dict[int, LlmCall] = {}
        self.prop_events: list[dict] = []
        self.unattached_reads: list[dict] = []
        self._active: dict[tuple[int, int], _ActiveResponse] = {}
        self._dirty_chain_ids: set[int] = set()

    def process(self, records: Iterable[dict]) -> None:
        for rec in records:
            self.process_one(rec)

    def process_one(self, rec: dict) -> None:
        if rec.get("type") == "PROP":
            # Track for storage layer; PROPs may also carry chain context.
            self.prop_events.append(rec)
            self._update_call_meta(rec)
            return
        fn = rec.get("function")
        if fn == "WRITE/SEND":
            self._handle_write(rec)
        elif fn == "READ/RECV":
            self._handle_read(rec)

    # --- internal -----------------------------------------------------------

    def _ensure_call(self, chain_id: int) -> LlmCall:
        call = self.calls.get(chain_id)
        if call is None:
            call = LlmCall(chain_id=chain_id)
            self.calls[chain_id] = call
        self._dirty_chain_ids.add(chain_id)
        return call

    def _update_call_meta(self, rec: dict) -> None:
        cid = rec.get("chain_id") or 0
        if cid <= 0:
            return
        call = self._ensure_call(cid)
        self._dirty_chain_ids.add(cid)
        if call.pid is None:
            call.pid = rec.get("pid")
        if call.tid is None:
            call.tid = rec.get("tid")
        if call.comm is None:
            call.comm = rec.get("comm")
        ts = rec.get("timestamp_ns") or 0
        if ts and (call.start_ts_ns == 0 or ts < call.start_ts_ns):
            call.start_ts_ns = ts
        if ts and ts > call.end_ts_ns:
            call.end_ts_ns = ts
        if not call.message_id and rec.get("message_id"):
            call.message_id = rec["message_id"]
        if not call.request_id and rec.get("request_id"):
            call.request_id = rec["request_id"]
        if not call.traceparent and rec.get("traceparent"):
            call.traceparent = rec["traceparent"]

    def _handle_write(self, rec: dict) -> None:
        cid = rec.get("chain_id") or 0
        if cid <= 0:
            # WRITE without chain_id is rare in practice; record but ignore
            self.unattached_reads.append(rec)
            return
        call = self._ensure_call(cid)
        self._update_call_meta(rec)
        call.write_records.append(rec)
        call.write_record_count += 1
        # Register the pending response before its first semantic READ. Some
        # providers send a header-only SSL chunk with chain_id=0.
        key = (rec.get("pid") or 0, rec.get("tid") or 0)
        ts = rec.get("timestamp_ns") or 0
        self._active[key] = _ActiveResponse(chain_id=cid, last_ts_ns=ts)

    def _handle_read(self, rec: dict) -> None:
        cid = rec.get("chain_id") or 0
        ts = rec.get("timestamp_ns") or 0
        pid = rec.get("pid") or 0
        tid = rec.get("tid") or 0
        key = (pid, tid)

        target_cid = cid
        if cid <= 0:
            # Fallback: route to whichever chain is currently active on (pid, tid)
            active = self._active.get(key)
            if active is None or (ts and ts - active.last_ts_ns > _FALLBACK_WINDOW_NS):
                if _is_http_chunk_terminator(rec.get("data")):
                    return
                self.unattached_reads.append(rec)
                return
            target_cid = active.chain_id
            call = self.calls.get(target_cid)
            if call is None:
                self.unattached_reads.append(rec)
                return
            call.fallback_read_count += 1
        else:
            call = self._ensure_call(cid)

        self._update_call_meta(rec) if cid > 0 else None
        if cid <= 0:
            # Even for fallback, update timestamps on the assigned call
            if ts and (call.start_ts_ns == 0 or ts < call.start_ts_ns):
                call.start_ts_ns = ts
            if ts and ts > call.end_ts_ns:
                call.end_ts_ns = ts

        call.read_records.append(rec)
        call.read_record_count += 1
        if ts and (not call.first_read_ts_ns or ts < call.first_read_ts_ns):
            call.first_read_ts_ns = ts
        if ts:
            call.last_read_ts_ns = max(call.last_read_ts_ns, ts)
        call.sse.feed(record_data_bytes(rec), ts_ns=ts)
        call.sse_event_count = max(call.sse_event_count, len(call.sse.events))
        self._dirty_chain_ids.add(target_cid)
        # Update fallback registry
        self._active[key] = _ActiveResponse(chain_id=target_cid, last_ts_ns=ts)
        if call.sse.closed:
            self._active.pop(key, None)

    # --- finalize -----------------------------------------------------------

    def finalize(self, chain_ids: Optional[Iterable[int]] = None) -> list[LlmCall]:
        out: list[LlmCall] = []
        selected = self.calls.keys() if chain_ids is None else chain_ids
        for cid in sorted(set(selected)):
            if cid not in self.calls:
                continue
            call = self.calls[cid]
            self._finalize_request(call)
            call.tool_calls = call.sse.finalize_tool_inputs()
            out.append(call)
        return out

    def dirty_chain_ids(self) -> list[int]:
        """Return chains changed since their last successful persistence."""
        return sorted(self._dirty_chain_ids)

    def mark_persisted(self, chain_ids: Iterable[int]) -> None:
        self._dirty_chain_ids.difference_update(chain_ids)

    def compact_persisted(self, chain_ids: Iterable[int]) -> None:
        """Release raw chunks after a completed call has been materialized."""
        for chain_id in chain_ids:
            call = self.calls.get(chain_id)
            if call is None or not call.sse.closed or call.request is None:
                continue
            call.write_records.clear()
            call.read_records.clear()
            call.request.body_raw = call.request.body_raw[:8192]
            call.sse.compact()

    @staticmethod
    def _finalize_request(call: LlmCall) -> None:
        if not call.write_records:
            return
        # Concatenate WRITE data fields in timestamp order (idempotent if already 1)
        ordered = sorted(call.write_records, key=lambda r: r.get("timestamp_ns") or 0)
        joined = b"".join(record_data_bytes(record) for record in ordered).decode(
            "utf-8", "replace"
        )
        call.request = parse_request(joined)


def _is_http_chunk_terminator(value: object) -> bool:
    return isinstance(value, str) and value.strip("\r\n \t") == "0"
