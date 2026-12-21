from __future__ import annotations

import gzip
import json
import unittest

from api.noise_reducer import reduce_audit_events
from consumer.chain_grouper import ChainGrouper
from consumer.http_parser import parse_request
from consumer.record_decoder import decode_record, record_data_bytes
from consumer.sse_assembler import SseAccumulator


def _sse(payload: object) -> str:
    data = payload if isinstance(payload, str) else json.dumps(
        payload, ensure_ascii=False, separators=(",", ":")
    )
    return f"data: {data}\r\n\r\n"


def _chunk(body: str) -> str:
    return f"{len(body.encode('utf-8')):x}\r\n{body}\r\n"


def _openai_wire() -> str:
    events = [
        _sse({
            "id": "chatcmpl_1",
            "object": "chat.completion.chunk",
            "model": "glm-test",
            "choices": [{
                "index": 0,
                "delta": {"role": "assistant", "reasoning_content": "先想"},
            }],
        }),
        _sse({
            "id": "chatcmpl_1",
            "object": "chat.completion.chunk",
            "model": "glm-test",
            "choices": [{"index": 0, "delta": {"content": "你好"}}],
        }),
        _sse({
            "id": "chatcmpl_1",
            "object": "chat.completion.chunk",
            "model": "glm-test",
            "choices": [{
                "index": 0,
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "weather", "arguments": "{\"city\":\""},
                    }],
                },
            }],
        }),
        _sse({
            "id": "chatcmpl_1",
            "object": "chat.completion.chunk",
            "model": "glm-test",
            "choices": [{
                "index": 0,
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "function": {"arguments": "北京\"}"},
                    }],
                },
            }],
        }),
        _sse({
            "id": "chatcmpl_1",
            "object": "chat.completion.chunk",
            "model": "glm-test",
            "choices": [{"index": 0, "finish_reason": "tool_calls", "delta": {}}],
            "usage": {
                "prompt_tokens": 10,
                "completion_tokens": 4,
                "total_tokens": 14,
                "prompt_tokens_details": {"cached_tokens": 7},
                "completion_tokens_details": {"reasoning_tokens": 2},
            },
        }),
        _sse("[DONE]"),
    ]
    headers = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
    )
    return headers + "".join(_chunk(event) for event in events) + "0\r\n\r\n"


class CollectorRecordDecoderTests(unittest.TestCase):
    def test_recovers_binary_byte_escapes_without_changing_literal_utf8(self) -> None:
        raw = (
            '{"function":"READ/RECV","buf_size":5,'
            '"data":"A\\u00ff\\u0000é"}'
        )

        record = decode_record(raw)

        self.assertEqual(record_data_bytes(record), b"A\xff\x00\xc3\xa9")

    def test_keeps_normal_openai_utf8_payload_unchanged(self) -> None:
        record = decode_record('{"buf_size":6,"data":"你好"}')

        self.assertEqual(record_data_bytes(record), "你好".encode("utf-8"))
        self.assertNotIn("_agentloupe_data_b64", record)


class AnthropicResponseTests(unittest.TestCase):
    def test_decodes_chunked_compressed_non_stream_message(self) -> None:
        payload = {
            "id": "msg_nonstream",
            "type": "message",
            "role": "assistant",
            "model": "claude-test",
            "content": [
                {"type": "text", "text": "done"},
                {
                    "type": "tool_use",
                    "id": "tool_1",
                    "name": "Bash",
                    "input": {"command": "pwd"},
                },
            ],
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 11, "output_tokens": 7},
        }
        compressed = gzip.compress(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        )
        headers = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json; charset=utf-8\r\n"
            b"Content-Encoding: gzip\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
        )
        wire = (
            headers
            + f"{len(compressed):x}\r\n".encode("ascii")
            + compressed
            + b"\r\n0\r\n\r\n"
        )
        accumulator = SseAccumulator()

        accumulator.feed(wire[:97])
        accumulator.feed(wire[97:])
        tools = accumulator.finalize_tool_inputs()

        self.assertTrue(accumulator.closed)
        self.assertIsNone(accumulator.decode_error)
        self.assertEqual(accumulator.provider, "anthropic")
        self.assertEqual(accumulator.message_id, "msg_nonstream")
        self.assertEqual(accumulator.model, "claude-test")
        self.assertEqual(accumulator.accumulated_text, "done")
        self.assertEqual(accumulator.stop_reason, "tool_use")
        self.assertEqual(accumulator.usage["input_tokens"], 11)
        self.assertEqual(accumulator.usage["output_tokens"], 7)
        self.assertEqual(len(tools), 1)
        self.assertEqual(tools[0].name, "Bash")
        self.assertEqual(tools[0].input, {"command": "pwd"})

    def test_preserves_anthropic_error_event(self) -> None:
        body = _sse({
            "type": "error",
            "error": {
                "type": "overloaded_error",
                "message": "service is temporarily overloaded",
            },
        })
        wire = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/event-stream\r\n"
            "Transfer-Encoding: chunked\r\n\r\n"
            + _chunk(body)
            + "0\r\n\r\n"
        )
        accumulator = SseAccumulator()

        accumulator.feed(wire)

        self.assertTrue(accumulator.closed)
        self.assertEqual(accumulator.provider, "anthropic")
        self.assertEqual(accumulator.error_type, "overloaded_error")
        self.assertEqual(
            accumulator.error_message,
            "service is temporarily overloaded",
        )


class OpenAiSseTests(unittest.TestCase):
    def test_reassembles_split_http_chunk_and_normalizes_openai(self) -> None:
        wire = _openai_wire()
        split_at = wire.index('"cached_tokens"') + 8
        accumulator = SseAccumulator()

        accumulator.feed(wire[:split_at], ts_ns=10)
        self.assertFalse(accumulator.closed)
        accumulator.feed(wire[split_at:], ts_ns=20)
        tools = accumulator.finalize_tool_inputs()

        self.assertEqual(accumulator.status_code, 200)
        self.assertEqual(accumulator.provider, "openai")
        self.assertEqual(accumulator.model, "glm-test")
        self.assertEqual(accumulator.message_id, "chatcmpl_1")
        self.assertEqual(accumulator.accumulated_text, "你好")
        self.assertEqual(accumulator.accumulated_thinking, "先想")
        self.assertEqual(accumulator.stop_reason, "tool_calls")
        self.assertTrue(accumulator.closed)
        self.assertEqual(accumulator.usage["input_tokens"], 10)
        self.assertEqual(accumulator.usage["output_tokens"], 4)
        self.assertEqual(accumulator.usage["cache_read_input_tokens"], 7)
        self.assertEqual(accumulator.usage["reasoning_tokens"], 2)
        self.assertEqual(len(tools), 1)
        self.assertEqual(tools[0].id, "call_1")
        self.assertEqual(tools[0].name, "weather")
        self.assertEqual(tools[0].input, {"city": "北京"})
        self.assertTrue(tools[0].input_parse_ok)

    def test_reassembles_when_every_transport_character_is_split(self) -> None:
        accumulator = SseAccumulator()
        for character in _openai_wire():
            accumulator.feed(character)

        self.assertTrue(accumulator.closed)
        self.assertEqual(accumulator.accumulated_text, "你好")
        self.assertEqual(accumulator.finalize_tool_inputs()[0].input, {"city": "北京"})

    def test_chain_fallback_keeps_split_terminal_chunk_attached(self) -> None:
        request_body = json.dumps({
            "model": "glm-test",
            "stream": True,
            "messages": [{"role": "user", "content": "hi"}],
        })
        request = (
            "POST /v1/chat/completions HTTP/1.1\r\n"
            "Host: example.test\r\n"
            "Content-Type: application/json\r\n\r\n"
            + request_body
        )
        wire = _openai_wire()
        header_end = wire.index("\r\n\r\n") + 4
        split_at = wire.index('"cached_tokens"') + 8
        records = [
            {
                "function": "WRITE/SEND",
                "timestamp_ns": 1,
                "chain_id": 9,
                "pid": 123,
                "tid": 123,
                "data": request,
            },
            {
                "function": "READ/RECV",
                "timestamp_ns": 2,
                "chain_id": 0,
                "pid": 123,
                "tid": 123,
                "data": wire[:header_end],
            },
            {
                "function": "READ/RECV",
                "timestamp_ns": 3,
                "chain_id": 9,
                "pid": 123,
                "tid": 123,
                "data": wire[header_end:split_at],
            },
            {
                "function": "READ/RECV",
                "timestamp_ns": 4,
                "chain_id": 0,
                "pid": 123,
                "tid": 123,
                "data": wire[split_at:],
            },
            {
                "function": "READ/RECV",
                "timestamp_ns": 5,
                "chain_id": 0,
                "pid": 123,
                "tid": 123,
                "data": "0\r\n\r\n",
            },
        ]

        grouper = ChainGrouper()
        grouper.process(records)
        calls = grouper.finalize()

        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].provider, "openai")
        self.assertEqual(calls[0].fallback_read_count, 2)
        self.assertEqual(calls[0].sse.status_code, 200)
        self.assertEqual(calls[0].sse.accumulated_text, "你好")
        self.assertEqual(calls[0].tool_calls[0].input, {"city": "北京"})
        self.assertEqual(grouper.unattached_reads, [])


class RequestNormalizationTests(unittest.TestCase):
    def test_hides_claude_client_metadata_only_in_normalized_anthropic_messages(self) -> None:
        content = [
            {"type": "text", "text": "<system-reminder>hidden</system-reminder>"},
            {
                "type": "text",
                "text": "<local-command-caveat>hidden</local-command-caveat>",
            },
            {
                "type": "text",
                "text": (
                    "<command-name>/clear</command-name>\n"
                    "<command-message>clear</command-message>\n"
                    "<command-args></command-args>"
                ),
            },
            {
                "type": "text",
                "text": "<local-command-stdout></local-command-stdout>",
            },
            {"type": "text", "text": "你好"},
        ]
        body = {
            "model": "claude-test",
            "messages": [{"role": "user", "content": content}],
        }
        request = parse_request(
            "POST /v1/messages HTTP/1.1\r\n"
            "Host: api.anthropic.com\r\n"
            "Content-Type: application/json\r\n\r\n"
            + json.dumps(body, ensure_ascii=False)
        )

        self.assertIsNotNone(request)
        assert request is not None
        self.assertEqual(
            request.messages[0]["content"],
            [{"type": "text", "text": "你好"}],
        )
        self.assertEqual(request.body_json["messages"][0]["content"], content)

        openai_request = parse_request(
            "POST /v1/chat/completions HTTP/1.1\r\n"
            "Host: api.example.test\r\n"
            "Content-Type: application/json\r\n\r\n"
            + json.dumps(body, ensure_ascii=False)
        )
        self.assertIsNotNone(openai_request)
        assert openai_request is not None
        self.assertEqual(openai_request.messages[0]["content"], content)

    def test_recognizes_vendor_prefixed_chat_completions_path(self) -> None:
        request = parse_request(
            "POST /api/coding/paas/v4/chat/completions HTTP/1.1\r\n"
            "Host: api.example.test\r\n"
            "Content-Type: application/json\r\n\r\n"
            '{"model":"openai-test","messages":[]}'
        )

        self.assertIsNotNone(request)
        assert request is not None
        self.assertEqual(request.provider, "openai")

    def test_recognizes_claude_messages_path_with_query_string(self) -> None:
        request = parse_request(
            "POST /v1/messages?beta=true HTTP/1.1\r\n"
            "Host: api.example.test\r\n"
            "Content-Type: application/json\r\n\r\n"
            '{"model":"claude-test","messages":[]}'
        )

        self.assertIsNotNone(request)
        assert request is not None
        self.assertEqual(request.provider, "anthropic")

    def test_normalizes_openai_history_and_tools(self) -> None:
        body = {
            "model": "glm-test",
            "messages": [
                {"role": "system", "content": "system"},
                {"role": "user", "content": "weather"},
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "weather",
                            "arguments": "{\"city\":\"Beijing\"}",
                        },
                    }],
                },
                {"role": "tool", "tool_call_id": "call_1", "content": "sunny"},
            ],
            "tools": [{
                "type": "function",
                "function": {
                    "name": "weather",
                    "description": "Get weather",
                    "parameters": {"type": "object"},
                },
            }],
        }
        request = parse_request(
            "POST /v1/chat/completions HTTP/1.1\r\n"
            "Host: example.test\r\n"
            "Content-Type: application/json\r\n\r\n"
            + json.dumps(body)
        )

        self.assertIsNotNone(request)
        assert request is not None
        self.assertEqual(request.provider, "openai")
        self.assertEqual(request.messages[2]["tool_calls"][0]["name"], "weather")
        self.assertEqual(
            request.messages[2]["tool_calls"][0]["input"],
            {"city": "Beijing"},
        )
        self.assertEqual(request.messages[3]["tool_call_id"], "call_1")
        self.assertEqual(request.tools[0]["input_schema"], {"type": "object"})


class ClaudeChainBoundaryTests(unittest.TestCase):
    def test_consecutive_posts_keep_unknown_sse_continuations_in_separate_chains(self) -> None:
        def request(prompt: str) -> str:
            body = json.dumps({
                "model": "claude-test",
                "stream": True,
                "messages": [{"role": "user", "content": prompt}],
            })
            return (
                "POST /v1/messages?beta=true HTTP/1.1\r\n"
                "Host: api.anthropic.com\r\n"
                "Content-Type: application/json\r\n\r\n"
                + body
            )

        def response(text: str) -> str:
            return (
                "HTTP/1.1 200 OK\r\n\r\n"
                "event: message_start\n"
                "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-test\"}}\n\n"
                "event: content_block_delta\n"
                f"data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":{json.dumps(text)}}}}}\n\n"
                "event: message_stop\n"
                "data: {\"type\":\"message_stop\"}\n\n"
            )

        first_response = response("one")
        second_response = response("two")
        records = []
        timestamp = 1
        for chain_id, prompt, wire in ((1, "first", first_response), (2, "second", second_response)):
            records.append({
                "function": "WRITE/SEND",
                "timestamp_ns": timestamp,
                "chain_id": chain_id,
                "pid": 77,
                "tid": 88,
                "data": request(prompt),
            })
            timestamp += 1
            split = wire.index("event: content_block_delta")
            records.append({
                "function": "READ/RECV",
                "timestamp_ns": timestamp,
                "chain_id": chain_id,
                "pid": 77,
                "tid": 88,
                "data": wire[:split],
            })
            timestamp += 1
            records.append({
                "function": "READ/RECV",
                "timestamp_ns": timestamp,
                "chain_id": 0,
                "pid": 77,
                "tid": 88,
                "data": wire[split:],
            })
            timestamp += 1

        grouper = ChainGrouper()
        grouper.process(records)
        calls = grouper.finalize()

        self.assertEqual([call.chain_id for call in calls], [1, 2])
        self.assertEqual([call.sse.accumulated_text for call in calls], ["one", "two"])
        self.assertEqual([call.provider for call in calls], ["anthropic", "anthropic"])
        self.assertEqual([call.fallback_read_count for call in calls], [1, 1])
        self.assertEqual(grouper.unattached_reads, [])


class R1DisplayDedupTests(unittest.TestCase):
    def test_collapses_repeated_response_r1_per_chain(self) -> None:
        events = []
        for index in range(3):
            events.append({
                "id": f"r1-{index}",
                "timestamp_ms": 1000 + index,
                "audit_type": "prop_r1_thread_attach",
                "pid": 123,
                "comm": "node",
                "summary": "chain=7 thread_attach",
                "details": {
                    "timestamp_ns": (1000 + index) * 1_000_000,
                    "event_id": index + 1,
                    "rule": 1,
                    "rule_name": "R1_THREAD_ATTACH",
                    "chain_id": 7,
                    "cls": 2,
                    "cls_name": "RESPONSE",
                },
            })
        events.append({
            "id": "prompt",
            "timestamp_ms": 999,
            "audit_type": "prop_r1_thread_attach",
            "pid": 123,
            "comm": "node",
            "details": {
                "timestamp_ns": 999_000_000,
                "event_id": 9,
                "rule": 1,
                "rule_name": "R1_THREAD_ATTACH",
                "chain_id": 7,
                "cls": 1,
                "cls_name": "PROMPT",
            },
        })

        reduced = reduce_audit_events(events)
        response_events = [
            event for event in reduced
            if event.get("details", {}).get("cls_name") == "RESPONSE"
        ]

        self.assertEqual(len(reduced), 2)
        self.assertEqual(len(response_events), 1)
        self.assertEqual(response_events[0]["details"]["raw_event_count"], 3)
        self.assertTrue(response_events[0]["details"]["r1_transition_deduplicated"])


if __name__ == "__main__":
    unittest.main()
