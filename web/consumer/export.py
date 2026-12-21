"""Export one capture as a JSON document.

The export can be stricter than the capture: a capture stored in `full` mode
can be exported as `redacted` or `metadata`, never the other way round.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Optional

from agentloupe.contracts import PROJECT_VERSION
from api.snapshot_builder import build_prop_graph, build_snapshot

from . import privacy
from .paths import PRIVATE_FILE_MODE


def _reshape_event(event: dict, mode: str) -> dict:
    details = event.get("details")
    if not isinstance(details, dict):
        return event
    details = dict(details)
    audit_type = event.get("audit_type") or ""
    if audit_type == "llm_prompt" and isinstance(details.get("request"), dict):
        details["request"] = privacy.shape_request(details["request"], mode)
    elif audit_type == "llm_response":
        if isinstance(details.get("response"), dict):
            details["response"] = privacy.shape_response(details["response"], mode)
        if isinstance(details.get("tool_calls"), list):
            details["tool_calls"] = privacy.shape_tool_calls(details["tool_calls"], mode)
    elif audit_type == "unattached_chunk":
        details = privacy.shape_raw_tls(details, mode)
    elif audit_type.startswith("prop_"):
        details = privacy.shape_prop(details, mode)
        for key in ("sample_event", "last_event"):
            if isinstance(details.get(key), dict):
                details[key] = privacy.shape_prop(details[key], mode)
    out = dict(event)
    out["details"] = details
    if mode != privacy.FULL and audit_type == "llm_response":
        out["summary"] = privacy.redact_text(out.get("summary") or "")
        if mode == privacy.METADATA:
            out["summary"] = f"{details.get('provider')}/{details.get('model') or '?'}: response"
    return out


def build_export(db_path: Path, capture_id: str, mode: Optional[str]) -> dict[str, Any]:
    snapshot = build_snapshot(db_path, capture_id=capture_id, audit_limit=200000)
    if snapshot is None or snapshot.get("capture") is None:
        raise KeyError(capture_id)
    stored_mode = snapshot["capture"].get("payload_mode") or privacy.FULL
    if stored_mode not in privacy.MODES:
        stored_mode = privacy.FULL   # legacy captures: assume everything was kept
    effective = privacy.stricter(mode, stored_mode) if mode else stored_mode

    if effective != stored_mode:
        snapshot["audit_events"] = [_reshape_event(e, effective) for e in snapshot["audit_events"]]
        for call in snapshot["tool_calls"]:
            call["input"] = privacy.shape_tool_input(call.get("input"), effective)
        for node in snapshot["process_nodes"]:
            node["argv"] = privacy.shape_argv(node.get("argv") or [], effective)
            node["command"] = privacy.shape_command(node.get("command"), effective)
    return {
        "format": "agentloupe-capture-export",
        "agentloupe_version": PROJECT_VERSION,
        "payload_mode": effective,
        "capture": snapshot["capture"],
        "snapshot": snapshot,
        "prop_graph": build_prop_graph(db_path, capture_id=capture_id),
    }


def write_export(document: dict, out: str) -> None:
    text = json.dumps(document, ensure_ascii=False, indent=1)
    if out == "-":
        sys.stdout.write(text + "\n")
        return
    path = Path(out)
    # O_NOFOLLOW: never write through a symlink planted at the target path.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, PRIVATE_FILE_MODE)
    try:
        os.fchmod(fd, PRIVATE_FILE_MODE)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(text + "\n")
    finally:
        if fd >= 0:
            os.close(fd)
