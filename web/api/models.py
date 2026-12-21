"""Typed FastAPI response contracts for the public read API."""
from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel


class CaptureInfo(BaseModel):
    id: str
    kind: str
    started_at_ms: int
    ended_at_ms: Optional[int] = None
    status: str
    payload_mode: str
    scope: dict[str, Any]
    command: list[str]
    source: Optional[str] = None
    llm_calls: int = 0
    audit_events: int = 0


class SnapshotSummary(BaseModel):
    llm_calls: int
    token_usage_rows: int
    audit_events: int
    tool_calls: int


class SnapshotTokenSummary(BaseModel):
    group: str
    input_tokens: int
    output_tokens: int
    total_tokens: int
    calls: int


class SnapshotNetworkTarget(BaseModel):
    pid: Optional[int] = None
    comm: Optional[str] = None
    host: str
    path: Optional[str] = None
    count: int
    error_count: int
    first_timestamp_ms: Optional[int] = None
    last_timestamp_ms: Optional[int] = None


class SnapshotProcessNode(BaseModel):
    id: str
    pid: int
    ppid: Optional[int] = None
    root_pid: Optional[int] = None
    start_timestamp_ms: Optional[int] = None
    end_timestamp_ms: Optional[int] = None
    comm: Optional[str] = None
    command: Optional[str] = None
    argv: list[str]
    cwd: Optional[str] = None
    exit_code: Optional[int] = None
    status: Optional[str] = None
    attributes: dict[str, Any]


class SnapshotAuditEvent(BaseModel):
    id: str
    timestamp_ms: int
    audit_type: str
    pid: Optional[int] = None
    comm: Optional[str] = None
    subject: Optional[str] = None
    action: Optional[str] = None
    target: Optional[str] = None
    status: Optional[str] = None
    summary: Optional[str] = None
    details: Any = None


class SnapshotToolCall(BaseModel):
    id: str
    chain_id: Optional[int] = None
    timestamp_ms: int
    tool_name: Optional[str] = None
    status: Optional[str] = None
    input: Any = None
    output: Any = None
    related_pid: Optional[int] = None


class SnapshotResponse(BaseModel):
    schema_version: int
    generated_at: str
    capture: Optional[CaptureInfo] = None
    summary: SnapshotSummary
    token_summary: list[SnapshotTokenSummary]
    network_targets: list[SnapshotNetworkTarget]
    process_nodes: list[SnapshotProcessNode]
    audit_events: list[SnapshotAuditEvent]
    tool_calls: list[SnapshotToolCall]


class PropGraphNode(BaseModel):
    id: str
    kind: str
    label: str
    pid: Optional[int] = None


class PropGraphEdge(BaseModel):
    id: str
    source: str
    target: str
    label: str
    audit_type: str
    chain_id: Optional[int] = None
    related_chain_id: Optional[int] = None
    related_det_pid: Optional[int] = None
    propagated: Optional[int] = None
    relation: Optional[int] = None
    relation_name: Optional[str] = None
    timestamp_ms: int
    cls_name: Optional[str] = None
    signal_class: Optional[str] = None
    noise_level: Optional[str] = None


class PropGraphSummary(BaseModel):
    node_count: int
    edge_count: int


class PropGraphResponse(BaseModel):
    capture_id: Optional[str] = None
    nodes: list[PropGraphNode]
    edges: list[PropGraphEdge]
    summary: PropGraphSummary
