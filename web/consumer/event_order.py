"""Stable ordering helpers for agentloupe JSONL records.

agentloupe emits records from multiple kernel/user-space channels. JSONL line
order is therefore the consumer arrival order, not a reliable global event
order. Downstream grouping and process graph derivation should use kernel
timestamps first.
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any


_MAX_INT = (1 << 63) - 1


def _positive_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value if value > 0 else 0
    if isinstance(value, str):
        try:
            parsed = int(value)
        except ValueError:
            return 0
        return parsed if parsed > 0 else 0
    return 0


def event_order_key(record: dict, input_index: int = 0) -> tuple[int, int, int, int]:
    """Return a stable chronological key for one raw record.

    `timestamp_ns` is authoritative. `event_id` is only a tie-breaker because
    some records legitimately carry event_id=0, and separate channels can
    arrive out of line. Records without a timestamp sort last while preserving
    original relative order.
    """
    ts_ns = _positive_int(record.get("timestamp_ns"))
    event_id = _positive_int(record.get("event_id"))
    return (
        0 if ts_ns else 1,
        ts_ns if ts_ns else _MAX_INT,
        event_id if event_id else _MAX_INT,
        input_index,
    )


def sort_records(records: Sequence[dict]) -> tuple[list[dict], int]:
    """Sort records by event time and report how many changed position."""
    indexed = list(enumerate(records))
    ordered = sorted(indexed, key=lambda item: event_order_key(item[1], item[0]))
    moved = sum(1 for new_index, (old_index, _) in enumerate(ordered) if new_index != old_index)
    return [record for _, record in ordered], moved
