"""Incrementally assemble Anthropic and OpenAI SSE responses.

AgentLoupe records SSL_read boundaries, which do not necessarily align with
HTTP chunk or SSE event boundaries. One :class:`SseAccumulator` therefore owns
the transport and protocol state for a complete LLM response stream.
"""
from __future__ import annotations

import codecs
import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from .content_decoder import decode_content


_STATUS_LINE_RE = re.compile(r"^HTTP/\d\.\d\s+(\d+)(?:\s+|$)", re.MULTILINE)
_SSE_SEPARATOR_RE = re.compile(r"\r?\n\r?\n")
_CHUNK_SIZE_RE = re.compile(br"^[0-9a-fA-F]+(?:;[^\r\n]*)?$")


@dataclass
class SseEvent:
    event: Optional[str] = None
    data: Optional[str] = None
    id: Optional[str] = None
    parsed_data: Optional[dict] = None
    raw_data: Optional[str] = None


@dataclass
class ToolUseBlock:
    id: str = ""
    name: str = ""
    input: Any = field(default_factory=dict)
    input_partial_json: str = ""
    input_parse_ok: bool = True
    index: int = -1


def _header_boundary(data: bytes) -> tuple[int, int] | None:
    idx = data.find(b"\r\n\r\n")
    if idx >= 0:
        return idx, 4
    idx = data.find(b"\n\n")
    if idx >= 0:
        return idx, 2
    return None


def _line_boundary(data: bytes) -> tuple[int, int] | None:
    idx = data.find(b"\r\n")
    if idx >= 0:
        return idx, 2
    idx = data.find(b"\n")
    if idx >= 0:
        return idx, 1
    return None


def _looks_chunked(data: bytes) -> bool:
    boundary = _line_boundary(data)
    if boundary is None:
        return False
    idx, _ = boundary
    return bool(_CHUNK_SIZE_RE.fullmatch(data[:idx].strip()))


def clean_chunked_content(content: str) -> str:
    """Decode a complete RFC 7230 chunked body, returning input on failure."""
    pending = content.encode("utf-8")
    decoded: list[bytes] = []
    saw_chunk = False

    while pending:
        boundary = _line_boundary(pending)
        if boundary is None:
            return content
        idx, sep_len = boundary
        size_line = pending[:idx].strip()
        if not _CHUNK_SIZE_RE.fullmatch(size_line):
            return content
        try:
            size = int(size_line.split(b";", 1)[0], 16)
        except ValueError:
            return content
        pending = pending[idx + sep_len :]
        saw_chunk = True
        if size == 0:
            break
        if len(pending) < size:
            return content
        decoded.append(pending[:size])
        pending = pending[size:]
        if pending.startswith(b"\r\n"):
            pending = pending[2:]
        elif pending.startswith(b"\n"):
            pending = pending[1:]
        else:
            return content

    if not saw_chunk:
        return content
    return b"".join(decoded).decode("utf-8", "replace")


def strip_http_header_block(data: str) -> tuple[Optional[int], str]:
    """If data starts with an HTTP response, return its status and body."""
    raw = data.encode("utf-8")
    if not raw.startswith(b"HTTP/"):
        return None, data
    boundary = _header_boundary(raw)
    if boundary is None:
        return None, data
    idx, sep_len = boundary
    headers_text = raw[:idx].decode("iso-8859-1", "replace")
    match = _STATUS_LINE_RE.search(headers_text)
    status = int(match.group(1)) if match else None
    return status, raw[idx + sep_len :].decode("utf-8", "replace")


def _parse_sse_block(block: str) -> Optional[SseEvent]:
    block = block.strip()
    if not block:
        return None

    event = SseEvent()
    data_lines: list[str] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if line.startswith("event:"):
            event.event = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].strip())
        elif line.startswith("id:"):
            event.id = line[3:].strip()

    if data_lines:
        combined = "\n".join(data_lines)
        event.data = combined
        try:
            parsed = json.loads(combined)
            event.parsed_data = parsed if isinstance(parsed, dict) else None
            if event.parsed_data is None:
                event.raw_data = combined
        except json.JSONDecodeError:
            event.raw_data = combined
    if event.event is None and event.data is None:
        return None
    return event


def parse_sse_events_from_chunk(chunk_content: str) -> list[SseEvent]:
    """Parse complete SSE blocks from already de-chunked text."""
    events: list[SseEvent] = []
    normalized = chunk_content.replace("\r\n", "\n")
    for block in normalized.split("\n\n"):
        event = _parse_sse_block(block)
        if event is not None:
            events.append(event)
    return events


def _text_from_content(value: Any) -> str:
    if isinstance(value, str):
        return value
    if not isinstance(value, list):
        return ""
    parts: list[str] = []
    for item in value:
        if isinstance(item, str):
            parts.append(item)
        elif isinstance(item, dict):
            text = item.get("text")
            if isinstance(text, str):
                parts.append(text)
    return "".join(parts)


def _parse_header_fields(headers: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in headers.splitlines()[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        fields[name.strip().lower()] = value.strip()
    return fields


@dataclass
class SseAccumulator:
    """State for one in-flight LLM response. Feed SSL_read data via :meth:`feed`."""

    status_code: Optional[int] = None
    accumulated_text: str = ""
    accumulated_thinking: str = ""
    events: list[SseEvent] = field(default_factory=list)
    tool_blocks: dict[int, ToolUseBlock] = field(default_factory=dict)
    usage: dict[str, int | float] = field(default_factory=dict)
    provider: Optional[str] = None
    model: Optional[str] = None
    message_id: Optional[str] = None
    stop_reason: Optional[str] = None
    content_type: Optional[str] = None
    content_encoding: Optional[str] = None
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    decode_error: Optional[str] = None
    response_json: Optional[dict] = None
    closed: bool = False
    raw_text_chunks: list[str] = field(default_factory=list)
    last_ts_ns: int = 0
    _headers_complete: bool = field(default=False, init=False, repr=False)
    _chunked_transfer: Optional[bool] = field(default=None, init=False, repr=False)
    _content_length: Optional[int] = field(default=None, init=False, repr=False)
    _entity_bytes_seen: int = field(default=0, init=False, repr=False)
    _entity_buffer: bytearray = field(default_factory=bytearray, init=False, repr=False)
    _body_finished: bool = field(default=False, init=False, repr=False)
    _transport_buffer: bytes = field(default=b"", init=False, repr=False)
    _chunk_size: Optional[int] = field(default=None, init=False, repr=False)
    _sse_buffer: str = field(default="", init=False, repr=False)
    _decoder: Any = field(
        default_factory=lambda: codecs.getincrementaldecoder("utf-8")("replace"),
        init=False,
        repr=False,
    )

    def feed(self, data: str | bytes, ts_ns: int = 0) -> None:
        if not data:
            return
        if ts_ns:
            self.last_ts_ns = ts_ns

        incoming = data if isinstance(data, bytes) else data.encode("utf-8")
        if not self._headers_complete:
            self._transport_buffer += incoming
            if self._transport_buffer.startswith(b"HTTP/"):
                boundary = _header_boundary(self._transport_buffer)
                if boundary is None:
                    return
                idx, sep_len = boundary
                headers = self._transport_buffer[:idx].decode("iso-8859-1", "replace")
                match = _STATUS_LINE_RE.search(headers)
                if match:
                    self.status_code = int(match.group(1))
                fields = _parse_header_fields(headers)
                self.content_type = fields.get("content-type")
                self.content_encoding = fields.get("content-encoding")
                self._chunked_transfer = "chunked" in fields.get(
                    "transfer-encoding", ""
                ).lower()
                content_length = fields.get("content-length")
                if content_length is not None:
                    try:
                        self._content_length = max(0, int(content_length))
                    except ValueError:
                        self._content_length = None
                body = self._transport_buffer[idx + sep_len :]
            else:
                body = self._transport_buffer
                self._chunked_transfer = _looks_chunked(body)
            self._transport_buffer = b""
            self._headers_complete = True
            self._feed_body(body)
            if self._content_length == 0 and not self._chunked_transfer:
                self._finish_body()
            return

        self._feed_body(incoming)

    def _feed_body(self, data: bytes) -> None:
        if not data:
            return
        if self._chunked_transfer:
            self._transport_buffer += data
            self._drain_chunked_body()
            return
        self._consume_entity(data)
        if (
            self._content_length is not None
            and self._entity_bytes_seen >= self._content_length
        ):
            self._finish_body()

    def _drain_chunked_body(self) -> None:
        while self._transport_buffer:
            if self._chunk_size is None:
                boundary = _line_boundary(self._transport_buffer)
                if boundary is None:
                    return
                idx, sep_len = boundary
                size_line = self._transport_buffer[:idx].strip()
                if not size_line:
                    self._transport_buffer = self._transport_buffer[idx + sep_len :]
                    continue
                if not _CHUNK_SIZE_RE.fullmatch(size_line):
                    pending = self._transport_buffer
                    self._transport_buffer = b""
                    self._chunked_transfer = False
                    self._feed_body(pending)
                    return
                self._chunk_size = int(size_line.split(b";", 1)[0], 16)
                self._transport_buffer = self._transport_buffer[idx + sep_len :]
                if self._chunk_size == 0:
                    self._chunk_size = None
                    self._transport_buffer = b""
                    self._finish_body()
                    return

            size = self._chunk_size
            if size is None or len(self._transport_buffer) < size:
                return
            body = self._transport_buffer[:size]
            self._transport_buffer = self._transport_buffer[size:]
            self._chunk_size = None
            self._consume_entity(body)

    def _consume_entity(self, data: bytes) -> None:
        if not data or self._body_finished:
            return
        self._entity_bytes_seen += len(data)
        if self._buffers_complete_body():
            self._entity_buffer.extend(data)
            if (
                not self._chunked_transfer
                and self._content_length is None
                and not self.content_encoding
            ):
                self._try_finish_buffered_json()
            return
        self._decode_sse_body(data)

    def _buffers_complete_body(self) -> bool:
        content_type = (self.content_type or "").lower()
        encoding = (self.content_encoding or "").strip().lower()
        return bool(encoding and encoding != "identity") or "json" in content_type

    def _finish_body(self) -> None:
        if self._body_finished:
            return
        self._body_finished = True
        if self._buffers_complete_body():
            try:
                decoded = decode_content(bytes(self._entity_buffer), self.content_encoding)
            except ValueError as exc:
                self.decode_error = str(exc)
                self.closed = True
                return
            self._decode_complete_body(decoded)
        else:
            self._decode_sse_body(b"", final=True)
        self.closed = True

    def _decode_complete_body(self, data: bytes) -> None:
        content_type = (self.content_type or "").lower()
        if "json" in content_type or data.lstrip().startswith((b"{", b"[")):
            self._decode_json_body(data)
            return
        self._decode_sse_body(data)
        self._decode_sse_body(b"", final=True)

    def _try_finish_buffered_json(self) -> None:
        try:
            payload = json.loads(bytes(self._entity_buffer).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return
        self._body_finished = True
        self._absorb_json_value(payload, bytes(self._entity_buffer))
        self.closed = True

    def _decode_json_body(self, data: bytes) -> None:
        try:
            payload = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.decode_error = f"invalid JSON response: {exc}"
            return
        self._absorb_json_value(payload, data)

    def _absorb_json_value(self, payload: Any, data: bytes) -> None:
        text = data.decode("utf-8", "replace")
        if text:
            self.raw_text_chunks.append(text)
        if not isinstance(payload, dict):
            self.decode_error = "JSON response is not an object"
            return
        self.response_json = payload
        self._absorb_json_response(payload)

    def _decode_sse_body(self, data: bytes, *, final: bool = False) -> None:
        text = self._decoder.decode(data, final=final)
        if not text:
            if not final:
                return
        else:
            self.raw_text_chunks.append(text)
            self._sse_buffer += text
        while True:
            match = _SSE_SEPARATOR_RE.search(self._sse_buffer)
            if match is None:
                break
            block = self._sse_buffer[: match.start()]
            self._sse_buffer = self._sse_buffer[match.end() :]
            event = _parse_sse_block(block)
            if event is not None:
                self._absorb(event)
        if final and self._sse_buffer.strip():
            pending = self._sse_buffer
            self._sse_buffer = ""
            event = _parse_sse_block(pending)
            if event is not None:
                self._absorb(event)
            elif not self.events:
                try:
                    payload = json.loads(pending)
                except json.JSONDecodeError:
                    return
                self._absorb_json_value(payload, pending.encode("utf-8"))

    def _absorb(self, event: SseEvent) -> None:
        self.events.append(event)
        if event.data and event.data.strip() == "[DONE]":
            self.provider = self.provider or "openai"
            self.closed = True
            return

        payload = event.parsed_data
        if not isinstance(payload, dict):
            return
        event_type = event.event or payload.get("type")
        if event_type in {
            "message_start",
            "content_block_start",
            "content_block_delta",
            "message_delta",
            "message_stop",
            "error",
        }:
            self.provider = self.provider or "anthropic"
            self._absorb_anthropic(event_type, payload)
        elif payload.get("object") in {"chat.completion", "chat.completion.chunk"} or isinstance(
            payload.get("choices"), list
        ):
            self.provider = self.provider or "openai"
            self._absorb_openai(payload)

    def _absorb_anthropic(self, event_type: str, payload: dict) -> None:
        if event_type == "message_start":
            message = payload.get("message")
            if isinstance(message, dict):
                self.message_id = _string(message.get("id")) or self.message_id
                self.model = _string(message.get("model")) or self.model
                usage = message.get("usage")
                if isinstance(usage, dict):
                    self._merge_usage(usage)
        elif event_type == "content_block_start":
            index = _integer(payload.get("index"), -1)
            block = payload.get("content_block")
            if not isinstance(block, dict):
                return
            block_type = block.get("type")
            if block_type == "tool_use":
                self.tool_blocks[index] = ToolUseBlock(
                    id=_string(block.get("id")) or "",
                    name=_string(block.get("name")) or "",
                    input=block.get("input") if block.get("input") is not None else {},
                    index=index,
                )
            elif block_type == "text":
                self.accumulated_text += _text_from_content(block.get("text"))
            elif block_type == "thinking":
                self.accumulated_thinking += _text_from_content(block.get("thinking"))
        elif event_type == "content_block_delta":
            index = _integer(payload.get("index"), -1)
            delta = payload.get("delta")
            if not isinstance(delta, dict):
                return
            delta_type = delta.get("type")
            if delta_type == "text_delta":
                self.accumulated_text += _string(delta.get("text")) or ""
            elif delta_type == "thinking_delta":
                self.accumulated_thinking += _string(delta.get("thinking")) or ""
            elif delta_type == "input_json_delta":
                partial = _string(delta.get("partial_json")) or ""
                tool = self.tool_blocks.get(index)
                if tool is not None:
                    tool.input_partial_json += partial
        elif event_type == "message_delta":
            delta = payload.get("delta")
            if isinstance(delta, dict):
                self.stop_reason = _string(delta.get("stop_reason")) or self.stop_reason
            usage = payload.get("usage")
            if isinstance(usage, dict):
                self._merge_usage(usage)
        elif event_type == "error":
            self._capture_error(payload)
            self.closed = True
        elif event_type == "message_stop":
            self.closed = True

    def _absorb_json_response(self, payload: dict) -> None:
        if payload.get("type") == "error" or (
            "error" in payload and not isinstance(payload.get("choices"), list)
        ):
            if payload.get("type") == "error":
                self.provider = self.provider or "anthropic"
            self._capture_error(payload)
            return

        if payload.get("type") == "message" or (
            payload.get("role") == "assistant" and "content" in payload
        ):
            self.provider = self.provider or "anthropic"
            self._absorb_anthropic_message(payload)
            return

        if payload.get("object") in {"chat.completion", "chat.completion.chunk"} or isinstance(
            payload.get("choices"), list
        ):
            self.provider = self.provider or "openai"
            self._absorb_openai(payload)

    def _absorb_anthropic_message(self, payload: dict) -> None:
        self.message_id = _string(payload.get("id")) or self.message_id
        self.model = _string(payload.get("model")) or self.model
        self.stop_reason = _string(payload.get("stop_reason")) or self.stop_reason
        usage = payload.get("usage")
        if isinstance(usage, dict):
            self._merge_usage(usage)

        content = payload.get("content")
        if isinstance(content, str):
            self.accumulated_text += content
            return
        if not isinstance(content, list):
            return
        for index, block in enumerate(content):
            if not isinstance(block, dict):
                continue
            block_type = block.get("type")
            if block_type == "text":
                self.accumulated_text += _text_from_content(block.get("text"))
            elif block_type == "thinking":
                self.accumulated_thinking += _text_from_content(block.get("thinking"))
            elif block_type == "tool_use":
                self.tool_blocks[index] = ToolUseBlock(
                    id=_string(block.get("id")) or "",
                    name=_string(block.get("name")) or "",
                    input=block.get("input") if block.get("input") is not None else {},
                    index=index,
                )

    def _capture_error(self, payload: dict) -> None:
        error = payload.get("error")
        if isinstance(error, dict):
            self.error_type = _string(error.get("type")) or self.error_type
            self.error_message = _string(error.get("message")) or self.error_message
        elif isinstance(error, str):
            self.error_message = error
        self.error_type = _string(payload.get("error_type")) or self.error_type
        self.error_message = _string(payload.get("message")) or self.error_message

    def _absorb_openai(self, payload: dict) -> None:
        self.message_id = _string(payload.get("id")) or self.message_id
        self.model = _string(payload.get("model")) or self.model
        usage = payload.get("usage")
        if isinstance(usage, dict):
            self._merge_openai_usage(usage)

        choices = payload.get("choices")
        if not isinstance(choices, list):
            return
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            finish_reason = _string(choice.get("finish_reason"))
            if finish_reason:
                self.stop_reason = finish_reason
            delta = choice.get("delta")
            if not isinstance(delta, dict):
                message = choice.get("message")
                delta = message if isinstance(message, dict) else {}

            self.accumulated_text += _text_from_content(delta.get("content"))
            reasoning = delta.get("reasoning_content")
            if reasoning is None:
                reasoning = delta.get("reasoning")
            self.accumulated_thinking += _text_from_content(reasoning)
            self._absorb_openai_tool_calls(delta.get("tool_calls"))

            function_call = delta.get("function_call")
            if isinstance(function_call, dict):
                self._absorb_openai_tool_calls(
                    [{"index": 0, "type": "function", "function": function_call}]
                )

    def _absorb_openai_tool_calls(self, value: Any) -> None:
        if not isinstance(value, list):
            return
        for position, item in enumerate(value):
            if not isinstance(item, dict):
                continue
            index = _integer(item.get("index"), position)
            tool = self.tool_blocks.get(index)
            if tool is None:
                tool = ToolUseBlock(index=index)
                self.tool_blocks[index] = tool
            tool_id = _string(item.get("id"))
            if tool_id:
                tool.id = tool_id
            function = item.get("function")
            if not isinstance(function, dict):
                continue
            name = _string(function.get("name"))
            if name:
                tool.name = name
            arguments = function.get("arguments")
            if isinstance(arguments, str):
                tool.input_partial_json += arguments
            elif arguments is not None:
                tool.input = arguments

    def _merge_openai_usage(self, usage: dict) -> None:
        self._merge_usage(usage)
        aliases = {
            "prompt_tokens": "input_tokens",
            "completion_tokens": "output_tokens",
        }
        for source, target in aliases.items():
            value = usage.get(source)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                self._merge_usage({target: value})
        prompt_details = usage.get("prompt_tokens_details")
        if isinstance(prompt_details, dict):
            cached = prompt_details.get("cached_tokens")
            if isinstance(cached, (int, float)) and not isinstance(cached, bool):
                self._merge_usage({"cache_read_input_tokens": cached})
        completion_details = usage.get("completion_tokens_details")
        if isinstance(completion_details, dict):
            reasoning = completion_details.get("reasoning_tokens")
            if isinstance(reasoning, (int, float)) and not isinstance(reasoning, bool):
                self._merge_usage({"reasoning_tokens": reasoning})

    def _merge_usage(self, usage: dict) -> None:
        for key, value in usage.items():
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                continue
            previous = self.usage.get(key)
            if previous is None or value > previous:
                self.usage[key] = value

    def finalize_tool_inputs(self) -> list[ToolUseBlock]:
        """Resolve streamed JSON argument fragments to values, best effort."""
        out: list[ToolUseBlock] = []
        for index in sorted(self.tool_blocks):
            tool = self.tool_blocks[index]
            if tool.input_partial_json:
                try:
                    tool.input = json.loads(tool.input_partial_json)
                    tool.input_parse_ok = True
                except json.JSONDecodeError:
                    tool.input_parse_ok = False
                    tool.input = {"_partial_json": tool.input_partial_json}
            out.append(tool)
        return out

    def compact(self) -> None:
        """Drop raw transport data while retaining the normalized response."""
        self.events.clear()
        self.raw_text_chunks.clear()
        self.response_json = None
        self._entity_buffer.clear()
        self._transport_buffer = b""
        self._sse_buffer = ""

    @property
    def response_text(self) -> str:
        return self.accumulated_text or self.accumulated_thinking


def _string(value: Any) -> Optional[str]:
    return value if isinstance(value, str) else None


def _integer(value: Any, default: int) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else default
