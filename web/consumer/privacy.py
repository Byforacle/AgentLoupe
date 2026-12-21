"""Payload retention modes and redaction.

Every capture is stored in one of three modes:

* ``metadata`` (default): models, timing, token usage, tool names, process,
  file and network behavior. No prompt, response, thinking or tool-argument
  text, and no raw TLS or file payload bytes.
* ``redacted``: conversation text and tool arguments are kept after secrets
  (API keys, tokens, passwords, private keys, credentials in URLs, query
  strings, command lines and environment assignments) are masked.
* ``full``: payloads are stored as captured. Credential headers and
  credentials in URLs are still masked because they never help an
  investigation.

The same functions shape data at write time and again at export time, so an
export can be stricter than the capture it comes from.
"""
from __future__ import annotations

import re
from typing import Any, Optional

METADATA = "metadata"
REDACTED = "redacted"
FULL = "full"
MODES = (METADATA, REDACTED, FULL)
_STRICTNESS = {FULL: 0, REDACTED: 1, METADATA: 2}

MASK = "[REDACTED]"

_CREDENTIAL_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "x-auth-token",
    "openai-organization",
    "anthropic-organization",
}

# A field, header, parameter or variable name that holds a credential.
# "tokens" (max_tokens, input_tokens, ...) is a count, not a secret.
_SECRET_NAME = (
    r"[A-Za-z0-9_.\-]*?(?:api[_\-]?key|secret|passw(?:or)?d|pwd|private[_\-]?key|"
    r"credential|authorization|cookie|session[_\-]?id|"
    r"(?:access|refresh|auth|id|session|bearer|api|csrf|xsrf)?[_\-]?token)"
    r"(?![A-Za-z])"
)
_SECRET_NAME_RE = re.compile(rf"^{_SECRET_NAME}[A-Za-z0-9_\-]*$", re.IGNORECASE)

_TEXT_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.DOTALL), MASK),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{8,}"), MASK),
    (re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{16,}"), MASK),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"), MASK),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), MASK),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), MASK),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"), MASK),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), MASK),
    (re.compile(r"\b(Bearer|Basic|Token)(\s+)[A-Za-z0-9._~+/=\-]{8,}", re.IGNORECASE),
     rf"\1\2{MASK}"),
    # scheme://user:password@host
    (re.compile(r"(\b[a-z][a-z0-9+.\-]*://)[^\s/@:]+:[^\s/@]+@", re.IGNORECASE),
     rf"\1{MASK}@"),
    # NAME=value, NAME: value, "NAME": "value", --name value, ?name=value
    (re.compile(
        rf"""(?P<name>{_SECRET_NAME})(?P<sep>["']?\s*[=:]\s*|\s+)(?P<q>["']?)"""
        r"""(?P<value>[^\s"'&,;}{]{4,})""",
        re.IGNORECASE,
    ), None),
]


def _mask_assignment(match: re.Match[str]) -> str:
    name, sep, quote = match.group("name"), match.group("sep"), match.group("q")
    if sep.isspace() and not name.startswith("-"):
        # "token value" in prose is too ambiguous; only flags take a space.
        return match.group(0)
    return f"{name}{sep}{quote}{MASK}"


def redact_text(value: str) -> str:
    """Mask secrets inside free text, command lines and URLs."""
    for pattern, replacement in _TEXT_RULES:
        if replacement is None:
            value = pattern.sub(_mask_assignment, value)
        else:
            value = pattern.sub(replacement, value)
    return value


def is_secret_name(name: str) -> bool:
    return bool(_SECRET_NAME_RE.match(name.strip()))


def redact_json(value: Any) -> Any:
    """Recursively mask secret-named fields and secrets inside strings."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_json(item) for item in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and is_secret_name(key) and isinstance(item, (str, int, float)):
                out[key] = MASK
            else:
                out[key] = redact_json(item)
        return out
    return value


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out = {}
    for name, value in headers.items():
        lowered = name.lower()
        if lowered in _CREDENTIAL_HEADERS or is_secret_name(lowered):
            out[name] = MASK
        else:
            out[name] = redact_text(value) if isinstance(value, str) else value
    return out


def redact_url(path: Optional[str]) -> Optional[str]:
    if not path:
        return path
    return redact_text(path)


def stricter(a: str, b: str) -> str:
    return a if _STRICTNESS.get(a, 2) >= _STRICTNESS.get(b, 2) else b


def _text_size(value: Any) -> int:
    if isinstance(value, str):
        return len(value)
    if isinstance(value, list):
        return sum(_text_size(item) for item in value)
    if isinstance(value, dict):
        return sum(_text_size(v) for k, v in value.items() if k in ("text", "content", "input"))
    return 0


def _block_types(content: Any) -> list[str]:
    if isinstance(content, str):
        return ["text"]
    if isinstance(content, list):
        return [
            str(item.get("type") or "block") if isinstance(item, dict) else "text"
            for item in content
        ]
    return []


def _message_outline(message: dict) -> dict:
    outline = {
        "role": message.get("role"),
        "chars": _text_size(message.get("content")),
        "blocks": _block_types(message.get("content")),
    }
    calls = message.get("tool_calls")
    if isinstance(calls, list):
        outline["tool_calls"] = [
            {"id": c.get("id"), "name": c.get("name")} for c in calls if isinstance(c, dict)
        ]
    return outline


_BODY_METADATA_KEYS = ("model", "stream", "max_tokens", "max_completion_tokens",
                       "temperature", "top_p", "tool_choice")


def shape_request(payload: dict, mode: str) -> dict:
    """Shape a normalized request payload (see storage.Store)."""
    payload = dict(payload)
    if "headers" in payload and isinstance(payload["headers"], dict):
        payload["headers"] = redact_headers(payload["headers"])
    if isinstance(payload.get("path"), str):
        payload["path"] = redact_url(payload["path"])
    if mode == FULL:
        return payload
    if mode == REDACTED:
        out = redact_json(payload)
        out["path"] = redact_url(payload.get("path"))
        out["headers"] = payload.get("headers", {})
        return out

    body = payload.get("body")
    messages = payload.get("messages") or []
    tools = payload.get("tools") or []
    summary: dict[str, Any] = {"payload_mode": METADATA}
    if isinstance(body, dict):
        summary.update({k: body[k] for k in _BODY_METADATA_KEYS if k in body})
    return {
        "method": payload.get("method"),
        "path": redact_url(payload.get("path")),
        "headers": payload.get("headers", {}),
        "body": summary,
        "messages": [_message_outline(m) for m in messages if isinstance(m, dict)],
        "tools": [{"name": t.get("name")} for t in tools if isinstance(t, dict)],
        "omitted": "request text is not stored in metadata mode",
    }


def _tool_call_outline(call: dict) -> dict:
    data = call.get("input")
    return {
        "id": call.get("id"),
        "name": call.get("name"),
        "index": call.get("index"),
        "input_keys": sorted(data) if isinstance(data, dict) else [],
    }


def shape_response(payload: dict, mode: str) -> dict:
    if mode == FULL:
        return payload
    if mode == REDACTED:
        return redact_json(payload)
    out = {
        key: payload.get(key)
        for key in ("status_code", "provider", "model", "message_id", "stop_reason",
                    "usage", "n_events", "content_type", "content_encoding", "decode_error")
    }
    error = payload.get("error")
    if isinstance(error, dict):
        message = error.get("message")
        out["error"] = {
            "type": error.get("type"),
            "message": redact_text(message) if isinstance(message, str) else message,
        }
    else:
        out["error"] = None
    out["text"] = None
    out["display_text"] = None
    out["thinking"] = None
    out["text_chars"] = len(payload.get("text") or "")
    out["thinking_chars"] = len(payload.get("thinking") or "")
    out["tool_calls"] = [
        _tool_call_outline(c) for c in payload.get("tool_calls") or [] if isinstance(c, dict)
    ]
    out["payload_mode"] = METADATA
    out["omitted"] = "response text is not stored in metadata mode"
    return out


def shape_tool_calls(calls: list[dict], mode: str) -> list[dict]:
    if mode == FULL:
        return calls
    if mode == REDACTED:
        return redact_json(calls)
    return [_tool_call_outline(c) for c in calls if isinstance(c, dict)]


def shape_tool_input(value: Any, mode: str) -> Any:
    if mode == FULL:
        return value
    if mode == REDACTED:
        return redact_json(value)
    return None


_PROP_PAYLOAD_FIELDS = ("wbuf", "rbuf")


def shape_prop(record: dict, mode: str) -> dict:
    """PROP records describe behavior; only file payload samples and command
    lines carry content."""
    if mode == FULL:
        return record
    out = {k: v for k, v in record.items() if k not in _PROP_PAYLOAD_FIELDS}
    if isinstance(out.get("cmdline"), str):
        out["cmdline"] = redact_text(out["cmdline"])
    return out


_RAW_PAYLOAD_FIELDS = ("data", "_agentloupe_data_b64")


def shape_raw_tls(record: dict, mode: str) -> dict:
    if mode == FULL:
        return record
    out = {k: v for k, v in record.items() if k not in _RAW_PAYLOAD_FIELDS}
    out["data_omitted"] = True
    return out


def shape_argv(argv: list[str], mode: str) -> list[str]:
    if mode == FULL:
        return argv
    return [redact_text(arg) for arg in argv]


def shape_command(command: Optional[str], mode: str) -> Optional[str]:
    if mode == FULL or not command:
        return command
    return redact_text(command)
