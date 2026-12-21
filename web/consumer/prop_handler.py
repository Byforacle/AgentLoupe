"""Convert agentloupe PROP records into AgentLoupe audit_event rows.

Each propagation rule (R1..R14) is encoded as audit_type="prop_<rule_name>".
Subject identifies the actor (comm + pid/tid), target picks the most relevant
sub-field per rule (fpath / fd / exe_path / cmdline). Full record is stored in
details_json for forensic display in the LogView and PropGraphView.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass
class AuditRow:
    id: str
    timestamp_ms: int
    audit_type: str
    pid: Optional[int]
    comm: Optional[str]
    subject: Optional[str]
    action: Optional[str]
    target: Optional[str]
    status: Optional[str]
    summary: Optional[str]
    details: dict  # serialised by the storage layer


_RULE_TO_SYSCALL: dict[int, str] = {
    1: "thread_attach",
    3: "fork",
    4: "write",
    5: "connect",
    6: "execve",
    8: "file_attach",
    9: "read",
    10: "close",
    11: "accept",
    12: "net_send",
    13: "net_recv",
    14: "fd_alias",
}


def _target_for_rule(rec: dict) -> Optional[str]:
    rule = rec.get("rule")
    if rule == 4 or rule == 8:
        return rec.get("fpath")
    if rule == 5:
        net = rec.get("net") or {}
        host = net.get("daddr")
        port = net.get("dport")
        if host and port:
            return f"{host}:{port}"
        fd = rec.get("fd")
        return f"fd:{fd}" if fd is not None else None
    if rule == 6:
        return rec.get("exe_path") or rec.get("cmdline")
    if rule == 9:
        fp = rec.get("fpath")
        fd = rec.get("fd")
        return fp or (f"fd:{fd}" if fd is not None else None)
    if rule in (11, 12, 13, 14):
        net = rec.get("net") or {}
        host = net.get("daddr") or net.get("saddr")
        port = net.get("dport") or net.get("sport")
        if host and port:
            return f"{host}:{port}"
        fd = rec.get("fd")
        return f"fd:{fd}" if fd is not None else None
    if rule in (1, 3):
        det = rec.get("det_pid")
        return f"pid:{det}" if det is not None else None
    return None


def prop_to_audit(rec: dict, audit_id: str) -> AuditRow:
    rule_name = (rec.get("rule_name") or f"rule_{rec.get('rule', '?')}").lower()
    audit_type = f"prop_{rule_name}"
    ts_ns = rec.get("timestamp_ns") or 0
    pid = rec.get("pid")
    tid = rec.get("tid")
    comm = rec.get("comm")
    subject = f"{comm}({pid}/{tid})" if comm else None
    target = _target_for_rule(rec)
    chain_id = rec.get("chain_id") or 0
    rule_num = rec.get("rule")
    syscall = _RULE_TO_SYSCALL.get(rule_num if isinstance(rule_num, int) else -1)
    action = syscall or rec.get("rule_name")
    if rule_num == 8 and rec.get("propagated") == 0 and rec.get("related_chain_id"):
        relation = rec.get("relation_name") or "related_chain"
        summary = f"chain={chain_id} touched chain={rec.get('related_chain_id')} file ({relation})"
    else:
        summary = f"chain={chain_id} {syscall or rec.get('rule_name', '')}".strip()
    return AuditRow(
        id=audit_id,
        timestamp_ms=ts_ns // 1_000_000,
        audit_type=audit_type,
        pid=pid,
        comm=comm,
        subject=subject,
        action=action,
        target=target,
        status=None,
        summary=summary or None,
        details=dict(rec),
    )
