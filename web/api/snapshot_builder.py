"""Build AgentLoupe snapshot payloads by reading the SQLite DB."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from agentloupe.contracts import SCHEMA_VERSION
from .noise_reducer import classify_event, reduce_audit_events


def _load_json(s: Optional[str]) -> Any:
    if s is None or s == "":
        return None
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        return s


def _connect(db_path: Path) -> sqlite3.Connection:
    # Read-only: the API never writes captured data.
    conn = sqlite3.connect(f"{Path(db_path).resolve().as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _capture_row(row: sqlite3.Row) -> dict:
    d = dict(row)
    scope = _load_json(d.pop("scope_json", None))
    command = _load_json(d.pop("command_json", None))
    d["scope"] = scope if isinstance(scope, dict) else {}
    d["command"] = command if isinstance(command, list) else []
    for key in ("collector_run_id", "clock_offset_ns", "attributes_json"):
        d.pop(key, None)
    return d


def list_captures(db_path: Path) -> list[dict]:
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            """SELECT c.*,
                      (SELECT COUNT(*) FROM llm_calls l WHERE l.capture_id = c.id) AS llm_calls,
                      (SELECT COUNT(*) FROM audit_events a WHERE a.capture_id = c.id) AS audit_events
                 FROM captures c ORDER BY c.started_at_ms DESC"""
        ).fetchall()
        return [_capture_row(row) for row in rows]
    finally:
        conn.close()


def _resolve_capture(conn: sqlite3.Connection, capture_id: Optional[str]) -> Optional[sqlite3.Row]:
    if capture_id:
        return conn.execute("SELECT * FROM captures WHERE id = ?", (capture_id,)).fetchone()
    return conn.execute(
        "SELECT * FROM captures ORDER BY started_at_ms DESC LIMIT 1"
    ).fetchone()


def build_snapshot(
    db_path: Path,
    capture_id: Optional[str] = None,
    audit_limit: int = 50000,
    audit_since_ms: Optional[int] = None,
) -> Optional[dict]:
    """Snapshot of one capture (the latest when `capture_id` is None).

    Returns None when an explicitly requested capture does not exist."""
    conn = _connect(db_path)
    try:
        capture = _resolve_capture(conn, capture_id)
        if capture is None and capture_id:
            return None
        cid = capture["id"] if capture is not None else ""
        return {
            "schema_version": SCHEMA_VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "capture": _capture_row(capture) if capture is not None else None,
            "summary": _summary(conn, cid),
            "token_summary": _token_summary(conn, cid),
            "network_targets": _network_targets(conn, cid),
            "process_nodes": _process_nodes(conn, cid),
            "audit_events": _audit_events(conn, cid, audit_limit, audit_since_ms),
            "tool_calls": _tool_calls(conn, cid),
        }
    finally:
        conn.close()


def _summary(conn: sqlite3.Connection, cid: str) -> dict:
    def count(table: str) -> int:
        return conn.execute(
            f"SELECT COUNT(*) FROM {table} WHERE capture_id = ?", (cid,)
        ).fetchone()[0]

    return {
        "llm_calls": count("llm_calls"),
        "token_usage_rows": count("token_usage"),
        "audit_events": count("audit_events"),
        "tool_calls": count("tool_calls"),
    }


def _token_summary(conn: sqlite3.Connection, cid: str) -> list[dict]:
    rows = conn.execute(
        """SELECT COALESCE(model, 'unknown') AS grp,
                  SUM(input_tokens) AS input_tokens,
                  SUM(output_tokens) AS output_tokens,
                  SUM(total_tokens) AS total_tokens,
                  COUNT(*) AS calls
             FROM token_usage WHERE capture_id = ? GROUP BY grp ORDER BY 5 DESC""",
        (cid,),
    ).fetchall()
    return [
        {
            "group": r["grp"],
            "input_tokens": r["input_tokens"] or 0,
            "output_tokens": r["output_tokens"] or 0,
            "total_tokens": r["total_tokens"] or 0,
            "calls": r["calls"] or 0,
        }
        for r in rows
    ]


def _network_targets(conn: sqlite3.Connection, cid: str) -> list[dict]:
    rows = conn.execute(
        """SELECT pid, comm, host, path, count, error_count, first_timestamp_ms, last_timestamp_ms
             FROM network_targets WHERE capture_id = ?""",
        (cid,),
    ).fetchall()
    return [dict(r) for r in rows]


def _process_nodes(conn: sqlite3.Connection, cid: str) -> list[dict]:
    rows = conn.execute(
        """SELECT id, pid, ppid, root_pid, start_timestamp_ms, end_timestamp_ms,
                  comm, command, argv_json, cwd, exit_code, status, attributes_json
             FROM process_nodes WHERE capture_id = ?""",
        (cid,),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        argv = _load_json(d.pop("argv_json")) or []
        d["argv"] = argv if isinstance(argv, list) else []
        attributes = _load_json(d.pop("attributes_json")) or {}
        d["attributes"] = attributes if isinstance(attributes, dict) else {}
        out.append(d)
    return out


def _audit_events(
    conn: sqlite3.Connection,
    cid: str,
    limit: int,
    since_ms: Optional[int] = None,
) -> list[dict]:
    rows = conn.execute(
        """SELECT id, timestamp_ms, audit_type, pid, comm, subject, action, target,
                  status, summary, details_json
             FROM (
               SELECT rowid AS ingestion_order, id, timestamp_ms, audit_type,
                      pid, comm, subject, action, target, status, summary, details_json
                 FROM audit_events
                WHERE capture_id = ? AND timestamp_ms >= ?
                ORDER BY timestamp_ms DESC, rowid DESC
                LIMIT ?
             )
            ORDER BY timestamp_ms ASC, ingestion_order ASC""",
        (cid, since_ms or 0, limit),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["details"] = _load_json(d.pop("details_json"))
        out.append(d)
    out.sort(key=_audit_event_sort_key)
    return reduce_audit_events(out)


def _audit_event_sort_key(event: dict) -> tuple[int, int, int, str]:
    details = event.get("details")
    details_dict = details if isinstance(details, dict) else {}
    timestamp_ms = event.get("timestamp_ms") or 0
    timestamp_ns = details_dict.get("timestamp_ns") or timestamp_ms * 1_000_000
    event_id = details_dict.get("event_id")
    if not isinstance(event_id, int) or event_id <= 0:
        event_id = 1 << 63
    return (timestamp_ms, timestamp_ns, event_id, event.get("id") or "")


def _tool_calls(conn: sqlite3.Connection, cid: str) -> list[dict]:
    rows = conn.execute(
        """SELECT id, chain_id, timestamp_ms, tool_name, status,
                  input_json, output_json, related_pid
             FROM tool_calls WHERE capture_id = ? ORDER BY timestamp_ms""",
        (cid,),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["input"] = _load_json(d.pop("input_json"))
        d["output"] = _load_json(d.pop("output_json"))
        out.append(d)
    return out


# --- PROP graph view ---------------------------------------------------------


def build_prop_graph(db_path: Path, capture_id: Optional[str] = None) -> Optional[dict]:
    """Build a node/edge graph from the PROP audit events of one capture.

    Nodes: distinct pids (and a small set of file/exec targets).
    Edges: one per PROP event, labelled with the rule name and chain_id.
    """
    conn = _connect(db_path)
    try:
        capture = _resolve_capture(conn, capture_id)
        if capture is None and capture_id:
            return None
        cid = capture["id"] if capture is not None else ""
        events = conn.execute(
            """SELECT id, timestamp_ms, audit_type, pid, comm, subject, action, target, details_json
                 FROM audit_events
                WHERE capture_id = ? AND audit_type LIKE 'prop_%'
                ORDER BY timestamp_ms""",
            (cid,),
        ).fetchall()
        proc_nodes = conn.execute(
            "SELECT pid, comm, command FROM process_nodes WHERE capture_id = ?", (cid,)
        ).fetchall()

        nodes: dict[str, dict] = {}
        for p in proc_nodes:
            nid = f"pid:{p['pid']}"
            nodes[nid] = {
                "id": nid,
                "kind": "process",
                "label": f"{p['comm'] or '?'}({p['pid']})",
                "pid": p["pid"],
            }

        prop_events = []
        for ev in events:
            loaded = _load_json(ev["details_json"]) or {}
            details = loaded if isinstance(loaded, dict) else {}
            prop_events.append((ev, details))
        prop_events.sort(
            key=lambda item: (
                item[0]["timestamp_ms"] or 0,
                item[1].get("timestamp_ns") or (item[0]["timestamp_ms"] or 0) * 1_000_000,
                item[1].get("event_id") if isinstance(item[1].get("event_id"), int) and item[1].get("event_id") > 0 else 1 << 63,
                item[0]["id"],
            )
        )

        edges = []
        for ev, details in prop_events:
            rule = details.get("rule")
            ev_pid = ev["pid"]
            # For fork (R3) the eBPF event fires inside the new child task, so
            # ev.pid IS the new pid; the parent is in details.ppid. Edge should
            # connect parent → child to make the fork tree visible.
            if rule == 3 and details.get("ppid"):
                src_pid = details["ppid"]
                target_pid = ev_pid
                src_id = f"pid:{src_pid}"
                target_id = f"pid:{target_pid}"
                if src_id not in nodes:
                    nodes[src_id] = {
                        "id": src_id, "kind": "process",
                        "label": f"pid {src_pid}", "pid": src_pid,
                    }
                if target_id not in nodes:
                    nodes[target_id] = {
                        "id": target_id, "kind": "process",
                        "label": f"{ev['comm'] or '?'}({target_pid})",
                        "pid": target_pid,
                    }
            else:
                src_id = f"pid:{ev_pid}" if ev_pid is not None else None
                if src_id and src_id not in nodes:
                    nodes[src_id] = {
                        "id": src_id, "kind": "process",
                        "label": f"{ev['comm'] or '?'}({ev_pid})",
                        "pid": ev_pid,
                    }
                target_id = _target_node_id(details, ev["target"])
                if target_id and target_id not in nodes:
                    nodes[target_id] = _node_from_target(target_id, details)
            if not src_id or not target_id or src_id == target_id:
                continue
            signal_class, noise_level = classify_event(
                {"comm": ev["comm"], "target": ev["target"]}, details
            )
            edges.append({
                "id": ev["id"],
                "signal_class": signal_class,
                "noise_level": noise_level,
                "source": src_id,
                "target": target_id,
                "label": ev["action"] or ev["audit_type"],
                "audit_type": ev["audit_type"],
                "chain_id": details.get("chain_id"),
                "related_chain_id": details.get("related_chain_id"),
                "related_det_pid": details.get("related_det_pid"),
                "propagated": details.get("propagated"),
                "relation": details.get("relation"),
                "relation_name": details.get("relation_name"),
                "timestamp_ms": ev["timestamp_ms"],
                "cls_name": details.get("cls_name"),
            })

        return {
            "capture_id": cid or None,
            "nodes": list(nodes.values()),
            "edges": edges,
            "summary": {
                "node_count": len(nodes),
                "edge_count": len(edges),
            },
        }
    finally:
        conn.close()


def _target_node_id(details: dict, raw_target: Optional[str]) -> Optional[str]:
    rule = details.get("rule")
    if rule in (1, 3):
        det = details.get("det_pid")
        return f"pid:{det}" if det is not None else None
    if rule in (5, 11, 12, 13, 14):
        net = details.get("net") if isinstance(details.get("net"), dict) else {}
        host = net.get("daddr") or net.get("saddr")
        port = net.get("dport") or net.get("sport")
        if host and port:
            return f"sock:{host}:{port}"
        fd = details.get("fd")
        return f"fd:{details.get('pid')}:{fd}" if fd is not None else None
    if rule in (4, 8):
        fp = details.get("fpath")
        return f"file:{fp}" if fp else None
    if rule == 6:
        exe = details.get("exe_path")
        return f"exe:{exe}" if exe else None
    if rule == 9:
        fp = details.get("fpath")
        return f"file:{fp}" if fp else None
    return f"misc:{raw_target}" if raw_target else None


def _node_from_target(node_id: str, details: dict) -> dict:
    if node_id.startswith("pid:"):
        return {
            "id": node_id,
            "kind": "process",
            "label": node_id,
            "pid": int(node_id.split(":")[1]) if node_id.split(":")[1].isdigit() else None,
        }
    if node_id.startswith("sock:"):
        return {"id": node_id, "kind": "fd", "label": node_id[5:]}
    if node_id.startswith("fd:"):
        return {"id": node_id, "kind": "fd", "label": node_id}
    if node_id.startswith("file:"):
        return {"id": node_id, "kind": "file", "label": node_id[5:]}
    if node_id.startswith("exe:"):
        return {"id": node_id, "kind": "exe", "label": node_id[4:]}
    return {"id": node_id, "kind": "misc", "label": node_id}
