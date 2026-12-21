"""Classify and collapse noisy PROP events for snapshot display.

The SQLite DB remains the forensic source of truth. This module only changes
the API snapshot representation so existing captures become easier to inspect
after restarting the web service.
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Optional


_COLLAPSE_RULES = {5, 12, 13, 14}
_COLLAPSE_WINDOW_NS = 100_000_000
_INET_FAMILIES = {2, 10}
_AF_UNIX = 1
# OpenClaw keeps its own session and UI state under ~/.openclaw.
_OPENCLAW_STATE_DIRS = (
    "/.openclaw/agents/",
    "/.openclaw/sessions/",
    "/.openclaw/tui/",
)
_OPENCLAW_FILE_MARKERS = (
    ".lock",
    ".trajectory",
    ".exec-approvals",
)
_ENV_BOOTSTRAP_COMMANDS = (
    "/bin/bash -l -c env -0",
    "bash -l -c env -0",
    "env -0",
    "run-parts --list",
    "locale-check",
)
_ENV_BOOTSTRAP_COMMS = {"env", "run-parts", "locale-check"}
_LLM_TRANSPORT_COMMS = {"openclaw", "libuv-worker", "node", "claude", "bun"}


def reduce_audit_events(events: list[dict]) -> list[dict]:
    """Add display metadata and collapse short runs of repetitive PROP noise."""
    classified = [_event_with_display_classification(event) for event in events]
    classified = _collapse_repeated_r1(classified)
    out: list[dict] = []
    group: list[dict] = []
    group_key: Optional[tuple] = None
    group_first_ns = 0
    group_last_ns = 0

    def flush_group() -> None:
        nonlocal group, group_key, group_first_ns, group_last_ns
        if not group:
            return
        if len(group) > 1:
            out.append(_collapse_group(group))
        else:
            out.append(group[0])
        group = []
        group_key = None
        group_first_ns = 0
        group_last_ns = 0

    for event in classified:
        key = _collapse_key(event)
        ts_ns = _event_timestamp_ns(event)
        if (
            key is not None
            and group
            and key == group_key
            and ts_ns - group_first_ns <= _COLLAPSE_WINDOW_NS
            and ts_ns >= group_last_ns
        ):
            group.append(event)
            group_last_ns = ts_ns
            continue

        flush_group()
        if key is None:
            out.append(event)
            continue
        group = [event]
        group_key = key
        group_first_ns = ts_ns
        group_last_ns = ts_ns

    flush_group()
    return out


def _collapse_repeated_r1(events: list[dict]) -> list[dict]:
    """Show one R1 semantic transition per chain/class for older captures."""
    groups: dict[tuple[Any, Any], list[dict]] = {}
    for event in events:
        key = _r1_transition_key(event)
        if key is not None:
            groups.setdefault(key, []).append(event)

    emitted: set[tuple[Any, Any]] = set()
    out: list[dict] = []
    for event in events:
        key = _r1_transition_key(event)
        if key is None:
            out.append(event)
            continue
        if key in emitted:
            continue
        emitted.add(key)
        group = groups[key]
        out.append(_collapse_r1_group(group) if len(group) > 1 else event)
    return out


def _r1_transition_key(event: dict) -> Optional[tuple[Any, Any]]:
    details = _details(event)
    if _as_int(details.get("rule")) != 1:
        return None
    chain_id = _as_int(details.get("chain_id"))
    if chain_id is None or chain_id <= 0:
        return None
    semantic_class = details.get("cls_name") or _as_int(details.get("cls"))
    return chain_id, semantic_class


def _collapse_r1_group(events: list[dict]) -> dict:
    collapsed = _collapse_group(events)
    details = _details(collapsed)
    first_details = _details(events[0])
    details["r1_transition_deduplicated"] = True
    details["cls"] = first_details.get("cls")
    details["cls_name"] = first_details.get("cls_name")
    collapsed["details"] = details
    semantic_class = first_details.get("cls_name") or first_details.get("cls") or "UNKNOWN"
    collapsed["summary"] = (
        f"chain={first_details.get('chain_id')} thread_attach {semantic_class} "
        f"({len(events)} raw detections)"
    )
    return collapsed


def _event_with_display_classification(event: dict) -> dict:
    details = event.get("details")
    if not isinstance(details, dict):
        return event

    enriched = dict(event)
    enriched_details = dict(details)
    signal_class, noise_level = _classify_event(enriched, enriched_details)
    enriched_details["signal_class"] = signal_class
    enriched_details["noise_level"] = noise_level
    enriched["details"] = enriched_details
    return enriched


def classify_event(event: dict, details: dict) -> tuple[str, str]:
    """(signal_class, noise_level) used to filter display noise."""
    return _classify_event(event, details)


def _classify_event(event: dict, details: dict) -> tuple[str, str]:
    rule = _as_int(details.get("rule"))
    net = _net(details)

    if rule in (3, 6):
        if _is_env_bootstrap(details):
            return "env_bootstrap", "core"
        return "core_process", "core"

    if _is_env_bootstrap(details):
        return "env_bootstrap", "context"

    if rule in (4, 8, 9, 10) and _is_internal_openclaw_file(event, details):
        return "internal_openclaw_file", "context"

    if rule == 1:
        return "process_context", "context"

    if _is_tool_stdio(rule, details, net):
        return "tool_stdio", "verbose"

    if _is_dns_local(net):
        return "dns_local", "context"

    if _is_llm_transport(event, details, net):
        return "llm_transport", "context"

    if _is_external_net(event, net):
        return "external_net", "context"

    if rule == 5:
        return "connect_label", "context"

    if rule in (12, 13):
        return "local_ipc", "verbose"

    return "propagation", "context"


def _collapse_key(event: dict) -> Optional[tuple]:
    details = _details(event)
    rule = _as_int(details.get("rule"))
    if rule not in _COLLAPSE_RULES:
        return None

    noise_level = details.get("noise_level")
    signal_class = details.get("signal_class")
    if noise_level != "verbose" and rule != 5:
        return None

    net = _net(details)
    if rule == 14:
        fd_key: Any = "*"
        sock_key: Any = "*"
    else:
        fd_key = details.get("fd")
        sock_key = net.get("sock_ptr") or event.get("target") or _network_endpoint(net)

    return (
        details.get("chain_id"),
        _first_tool_call_id(details),
        event.get("pid"),
        details.get("tid"),
        event.get("comm"),
        rule,
        fd_key,
        signal_class,
        sock_key,
    )


def _collapse_group(events: list[dict]) -> dict:
    first = events[0]
    last = events[-1]
    first_details = _details(first)
    last_details = _details(last)
    event_ids = [_event_id(event) for event in events]
    raw_ids = [event.get("id") for event in events if event.get("id")]
    raw_count = len(events)
    total_bytes = sum(_event_bytes(_details(event)) for event in events)
    total_ops = sum(_event_count(_details(event)) for event in events)
    rule_counts = Counter(_rule_label(_details(event)) for event in events)
    signal_class = first_details.get("signal_class") or "propagation"
    raw_noise_level = first_details.get("noise_level") or "context"
    first_ns = _event_timestamp_ns(first)
    last_ns = _event_timestamp_ns(last)

    collapsed_details = {
        "collapsed": True,
        "raw_event_count": raw_count,
        "raw_operation_count": total_ops,
        "event_ids": event_ids,
        "raw_ids": raw_ids,
        "signal_class": signal_class,
        "noise_level": "context",
        "collapsed_noise_level": raw_noise_level,
        "first_timestamp_ns": first_ns,
        "last_timestamp_ns": last_ns,
        "first_event_id": event_ids[0] if event_ids else None,
        "last_event_id": event_ids[-1] if event_ids else None,
        "rule": first_details.get("rule"),
        "rule_name": first_details.get("rule_name"),
        "cls": first_details.get("cls"),
        "cls_name": first_details.get("cls_name"),
        "rule_counts": dict(rule_counts),
        "pid": first.get("pid"),
        "tid": first_details.get("tid"),
        "comm": first.get("comm"),
        "fd": first_details.get("fd"),
        "chain_id": first_details.get("chain_id"),
        "related_chain_id": first_details.get("related_chain_id"),
        "related_det_pid": first_details.get("related_det_pid"),
        "propagated": first_details.get("propagated"),
        "relation": first_details.get("relation"),
        "relation_name": first_details.get("relation_name"),
        "tool_call_ids": first_details.get("tool_call_ids") or [],
        "message_id": first_details.get("message_id"),
        "request_id": first_details.get("request_id"),
        "traceparent": first_details.get("traceparent"),
        "total_bytes": total_bytes,
        "net": first_details.get("net"),
        "sample_event": first_details,
        "last_event": last_details,
    }

    collapsed = dict(first)
    collapsed["id"] = f"{first.get('id')}:collapsed:{raw_count}"
    collapsed["timestamp_ms"] = first.get("timestamp_ms")
    collapsed["summary"] = _collapsed_summary(
        signal_class=signal_class,
        rule=first_details.get("rule"),
        rule_name=first_details.get("rule_name"),
        count=raw_count,
        total_ops=total_ops,
        total_bytes=total_bytes,
        fd=first_details.get("fd"),
        target=first.get("target"),
    )
    collapsed["details"] = collapsed_details
    if not collapsed.get("target"):
        collapsed["target"] = _network_endpoint(_net(first_details)) or _fd_target(first_details)
    if last.get("timestamp_ms") != first.get("timestamp_ms"):
        collapsed["status"] = f"{first.get('timestamp_ms')}..{last.get('timestamp_ms')}"
    return collapsed


def _collapsed_summary(
    *,
    signal_class: str,
    rule: Any,
    rule_name: Any,
    count: int,
    total_ops: int,
    total_bytes: int,
    fd: Any,
    target: Any,
) -> str:
    label = str(rule_name or f"R{rule}" if rule is not None else "PROP")
    where = f" fd={fd}" if fd is not None else (f" {target}" if target else "")
    bytes_part = f", {total_bytes} bytes" if total_bytes else ""
    ops_part = f", {total_ops} ops" if total_ops and total_ops != count else ""
    if signal_class == "tool_stdio":
        return f"collapsed {count} stdio/pipe events ({label}{where}{bytes_part}{ops_part})"
    if rule == 5:
        return f"collapsed {count} connect label repeats ({label}{where}{ops_part})"
    if rule == 14:
        return f"collapsed {count} fd alias events ({label}{where})"
    return f"collapsed {count} {signal_class} events ({label}{where}{bytes_part}{ops_part})"


def _is_tool_stdio(rule: Optional[int], details: dict, net: dict) -> bool:
    if rule == 14:
        return True
    fd = _as_int(details.get("fd"))
    src_fd = _as_int(net.get("src_fd"))
    dst_fd = _as_int(net.get("dst_fd"))
    if fd in (0, 1, 2) or src_fd in (0, 1, 2) or dst_fd in (0, 1, 2):
        return True
    family = _as_int(net.get("family"))
    if family == _AF_UNIX:
        return True
    if rule in (12, 13) and family not in _INET_FAMILIES and not _network_endpoint(net):
        return True
    return False


def _is_dns_local(net: dict) -> bool:
    if not net:
        return False
    ports = {_as_int(net.get("dport")), _as_int(net.get("sport"))}
    addrs = {net.get("daddr"), net.get("saddr")}
    return 53 in ports and bool(addrs & {"127.0.0.53", "127.0.0.1", "::1"})


def _is_llm_transport(event: dict, details: dict, net: dict) -> bool:
    comm = str(event.get("comm") or details.get("comm") or "")
    endpoint = _network_endpoint(net) or str(event.get("target") or "")
    ports = {_as_int(net.get("dport")), _as_int(net.get("sport"))}
    if comm in _LLM_TRANSPORT_COMMS and (443 in ports or endpoint.endswith(":443")):
        return True
    return False


def _is_external_net(event: dict, net: dict) -> bool:
    endpoint = _network_endpoint(net) or str(event.get("target") or "")
    if not endpoint:
        return False
    host = endpoint.rsplit(":", 1)[0]
    if host.startswith(("127.", "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.")):
        return False
    if host in {"", "::1", "localhost"}:
        return False
    family = _as_int(net.get("family"))
    return family in _INET_FAMILIES or "." in host or ":" in endpoint


def _is_internal_openclaw_file(event: dict, details: dict) -> bool:
    path = str(details.get("fpath") or event.get("target") or "")
    if not path:
        return False
    return any(part in path for part in _OPENCLAW_STATE_DIRS) or any(
        marker in path for marker in _OPENCLAW_FILE_MARKERS
    )


def _is_env_bootstrap(details: dict) -> bool:
    cmdline = _normalize_cmdline(details.get("cmdline"))
    comm = str(details.get("comm") or "")
    if any(command in cmdline for command in _ENV_BOOTSTRAP_COMMANDS):
        return True
    return comm in _ENV_BOOTSTRAP_COMMS and bool(cmdline)


def _normalize_cmdline(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return value.replace("\x00", " ").strip()


def _details(event: dict) -> dict:
    details = event.get("details")
    return details if isinstance(details, dict) else {}


def _net(details: dict) -> dict:
    net = details.get("net")
    return net if isinstance(net, dict) else {}


def _event_timestamp_ns(event: dict) -> int:
    details = _details(event)
    ts_ns = _as_int(details.get("timestamp_ns"))
    if ts_ns is not None:
        return ts_ns
    first_ns = _as_int(details.get("first_timestamp_ns"))
    if first_ns is not None:
        return first_ns
    return int(event.get("timestamp_ms") or 0) * 1_000_000


def _event_id(event: dict) -> Any:
    details = _details(event)
    event_id = details.get("event_id")
    return event_id if event_id is not None else event.get("id")


def _event_bytes(details: dict) -> int:
    value = _as_int(details.get("total_bytes"))
    if value is not None:
        return value
    net = _net(details)
    value = _as_int(net.get("bytes"))
    return value or 0


def _event_count(details: dict) -> int:
    return _as_int(details.get("count")) or 1


def _first_tool_call_id(details: dict) -> Any:
    tool_call_ids = details.get("tool_call_ids")
    if isinstance(tool_call_ids, list) and tool_call_ids:
        return tool_call_ids[0]
    return details.get("message_id") or details.get("request_id")


def _rule_label(details: dict) -> str:
    return str(details.get("rule_name") or details.get("rule") or "unknown")


def _network_endpoint(net: dict) -> Optional[str]:
    host = net.get("daddr") or net.get("saddr")
    port = net.get("dport") or net.get("sport")
    if host and port:
        return f"{host}:{port}"
    return None


def _fd_target(details: dict) -> Optional[str]:
    fd = details.get("fd")
    return f"fd:{fd}" if fd is not None else None


def _as_int(value: Any) -> Optional[int]:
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
