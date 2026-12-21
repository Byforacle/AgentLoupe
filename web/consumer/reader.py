"""Read agentloupe JSONL output from a file or a stream."""
from __future__ import annotations

import sys
from typing import IO, Iterator, Union

from .record_decoder import decode_record


def iter_records(source: Union[str, IO[str]]) -> Iterator[dict]:
    """Yield decoded JSON objects line-by-line.

    `source` is either a path string or an already-open text stream. Malformed
    lines are skipped with a warning to stderr (agentloupe can emit
    truncated lines when it shuts down mid-write).
    """
    if hasattr(source, "read"):
        stream = source
        owns = False
    else:
        stream = open(source, "r", encoding="utf-8", errors="replace")
        owns = True

    try:
        for lineno, raw in enumerate(stream, 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                yield decode_record(raw)
            except ValueError as e:
                sys.stderr.write(f"reader: skip line {lineno}: {e}\n")
    finally:
        if owns:
            stream.close()


def iter_stdin() -> Iterator[dict]:
    return iter_records(sys.stdin)
