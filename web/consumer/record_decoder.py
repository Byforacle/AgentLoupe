"""Decode collector JSONL records without losing captured binary bytes."""
from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any


_EXACT_DATA_B64 = "_agentloupe_data_b64"
_DATA_FIELD_RE = re.compile(r'"data"\s*:\s*')
_SIMPLE_ESCAPES = {
    '"': ord('"'),
    "\\": ord("\\"),
    "/": ord("/"),
    "b": 8,
    "f": 12,
    "n": 10,
    "r": 13,
    "t": 9,
}


def decode_record(raw: str) -> dict[str, Any]:
    """Decode one collector line and preserve the exact top-level data bytes.

    The collector writes valid UTF-8 literally, but represents an invalid byte
    as ``\\u00xx`` so its stdout remains JSON. ``json.loads`` cannot distinguish
    that byte escape from a real Unicode code point. We recover the original
    bytes from the JSON token and accept them only when their length matches the
    collector's ``buf_size`` metadata.
    """
    record = json.loads(raw)
    if not isinstance(record, dict):
        raise json.JSONDecodeError("collector record is not an object", raw, 0)

    expected_size = record.get("buf_size")
    decoded_data = record.get("data")
    if not isinstance(expected_size, int) or not isinstance(decoded_data, str):
        return record

    try:
        exact_data = _extract_data_bytes(raw)
    except (IndexError, KeyError, UnicodeError, ValueError):
        return record
    if exact_data is None or len(exact_data) != expected_size:
        return record

    if exact_data != decoded_data.encode("utf-8"):
        record[_EXACT_DATA_B64] = base64.b64encode(exact_data).decode("ascii")
    return record


def record_data_bytes(record: dict[str, Any]) -> bytes:
    """Return exact captured payload bytes when available."""
    encoded = record.get(_EXACT_DATA_B64)
    if isinstance(encoded, str):
        try:
            return base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):
            pass
    data = record.get("data")
    return data.encode("utf-8") if isinstance(data, str) else b""


def record_data_text(record: dict[str, Any]) -> str:
    """Return captured payload as best-effort UTF-8 text."""
    return record_data_bytes(record).decode("utf-8", "replace")


def _extract_data_bytes(raw: str) -> bytes | None:
    match = _DATA_FIELD_RE.search(raw)
    if match is None:
        return None
    start = match.end()
    if raw.startswith("null", start):
        return None
    if start >= len(raw) or raw[start] != '"':
        raise ValueError("data is not a JSON string")

    out = bytearray()
    index = start + 1
    while index < len(raw):
        char = raw[index]
        if char == '"':
            return bytes(out)
        if char != "\\":
            out.extend(char.encode("utf-8"))
            index += 1
            continue

        index += 1
        escape = raw[index]
        if escape != "u":
            out.append(_SIMPLE_ESCAPES[escape])
            index += 1
            continue

        codepoint = int(raw[index + 1 : index + 5], 16)
        if codepoint <= 0xFF:
            out.append(codepoint)
        else:
            out.extend(chr(codepoint).encode("utf-8"))
        index += 5

    raise ValueError("unterminated data string")
