"""Turn collector JSONL into captures.

A collector run starts with a SESSION record. A file holding several runs
(appended captures, or a restarted collector) is split at every SESSION
record, and each run becomes its own capture, because chain ids restart at 1
in every run. Records before the first SESSION record (files written by older
collectors) form one capture of their own.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Iterable, Optional

from .chain_grouper import ChainGrouper
from .event_order import sort_records
from .storage import Store


def is_session(record: dict) -> bool:
    return record.get("type") == "SESSION"


def split_sessions(records: Iterable[dict]) -> list[list[dict]]:
    segments: list[list[dict]] = []
    current: list[dict] = []
    for record in records:
        if is_session(record) and current:
            segments.append(current)
            current = []
        current.append(record)
    if current:
        segments.append(current)
    return segments


def file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def ingest_segment(store: Store, segment: list[dict], *, source: Optional[str],
                   attributes: Optional[dict] = None) -> dict:
    session = segment[0] if segment and is_session(segment[0]) else None
    events = segment[1:] if session else segment
    scope = session.get("scope") if session else None
    store.begin_capture("ingest", scope=scope if isinstance(scope, dict) else None,
                        source=source, attributes=attributes)
    if session:
        store.note_session(session)

    ordered, reordered = sort_records(events)
    grouper = ChainGrouper()
    grouper.process(ordered)
    calls = grouper.finalize()
    store.derive_process_nodes(grouper.prop_events)
    store.write_calls(calls)
    store.write_props(grouper.prop_events)
    if grouper.unattached_reads:
        store.write_unattached(grouper.unattached_reads)
    store.end_capture("complete")
    return {
        "capture_id": store.capture_id,
        "input_records": len(events),
        "llm_calls": len(calls),
        "prop_events": len(grouper.prop_events),
        "unattached": len(grouper.unattached_reads),
        "reordered_records": reordered,
    }


def ingest(store: Store, records: Iterable[dict], *, source: Optional[str],
           attributes: Optional[dict] = None) -> list[dict]:
    return [
        ingest_segment(store, segment, source=source, attributes=attributes)
        for segment in split_sessions(records)
    ]
