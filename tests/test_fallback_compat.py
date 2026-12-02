import json
import unittest
from unittest.mock import AsyncMock, patch

import gateway as gw


class FallbackCompatibilityTests(unittest.TestCase):
    def test_responses_body_maps_text_limits_tools_and_tool_history(self):
        request = {
            "model": "source-model",
            "instructions": "Be brief",
            "input": [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello"}, {"type": "text", "text": " there"}]},
                {"type": "function_call", "call_id": "call-1", "name": "lookup", "arguments": "{\"q\":1}"},
                {"type": "function_call_output", "call_id": "call-1", "output": "result"},
            ],
            "max_output_tokens": 60,
            "tools": [{"type": "function", "name": "lookup", "description": "Find", "parameters": {"type": "object"}, "strict": True}],
            "tool_choice": {"type": "function", "name": "lookup"},
            "stream": True,
        }
        converted = gw.responses_to_chat(request)
        self.assertEqual(converted["max_tokens"], 60)
        self.assertTrue(converted["stream"])
        self.assertEqual(converted["messages"], [
            {"role": "system", "content": "Be brief"},
            {"role": "user", "content": "hello there"},
            {"role": "assistant", "tool_calls": [{"id": "call-1", "type": "function", "function": {"name": "lookup", "arguments": "{\"q\":1}"}}]},
            {"role": "tool", "tool_call_id": "call-1", "content": "result"},
        ])
        self.assertEqual(converted["tools"][0]["function"]["strict"], True)
        self.assertNotIn("input", converted)
        self.assertNotIn("max_output_tokens", converted)

    def test_unsupported_image_and_stateful_requests_fail_clearly(self):
        with self.assertRaisesRegex(gw.FallbackRequestError, "non-text"):
            gw.responses_to_chat({"input": [{"type": "message", "role": "user", "content": [{"type": "input_image", "image_url": "x"}]}]})
        with self.assertRaisesRegex(gw.FallbackRequestError, "previous_response_id"):
            gw.responses_to_chat({"input": "hi", "previous_response_id": "resp_1"})
        with self.assertRaisesRegex(gw.FallbackRequestError, "web_search"):
            gw.responses_to_chat({"input": "hi", "tools": [{"type": "web_search_preview"}]})

    def test_nonstream_chat_response_becomes_responses_shape(self):
        data = json.dumps({"id": "chat-1", "model": "fallback", "created": 10,
                           "choices": [{"finish_reason": "tool_calls", "message": {
                               "content": "answer", "tool_calls": [{"id": "call-1", "function": {"name": "lookup", "arguments": "{}"}}]}}],
                           "usage": {"prompt_tokens": 3, "completion_tokens": 4}}).encode()
        result = gw.chat_to_responses(data)
        self.assertEqual(result["object"], "response")
        self.assertEqual(result["output"][0]["content"][0]["text"], "answer")
        self.assertEqual(result["output"][1]["type"], "function_call")
        self.assertEqual(result["usage"]["total_tokens"], 7)

    def test_sse_text_and_tool_deltas_convert_to_responses_events(self):
        chunks = [
            {"id": "chat-stream", "created": 42, "model": "fallback", "choices": [{"index": 0, "delta": {"content": "hello"}}]},
            {"id": "chat-stream", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call-1", "function": {"name": "lookup", "arguments": "{\"x\":"}}]}}]},
            {"id": "chat-stream", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "1}"}}]}}]},
            {"id": "chat-stream", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
            {"id": "chat-stream", "choices": [], "usage": {"prompt_tokens": 1, "completion_tokens": 2}},
        ]
        raw = "".join("data: " + json.dumps(chunk) + "\n\n" for chunk in chunks) + "data: [DONE]\n\n"
        source = raw.encode()
        self.assertTrue(gw.response_has_text(source, "text/event-stream", True))
        converted = gw.chat_sse_to_responses(source)
        events = list(gw.sse_json_events(converted))
        self.assertEqual(events[-1]["type"], "response.completed")
        self.assertEqual(events[-1]["response"]["output"][0]["content"][0]["text"], "hello")
        self.assertEqual(events[-1]["response"]["output"][1]["arguments"], "{\"x\":1}")
        self.assertIn("event: response.output_text.delta\n", converted.decode())

    def test_empty_or_error_sse_is_not_a_success(self):
        error = b'data: {"error":{"message":"rejected"}}\n\n'
        self.assertFalse(gw.response_has_text(error, "text/event-stream", True))
        with self.assertRaises(gw.FallbackRequestError):
            gw.chat_sse_to_responses(error)
        self.assertFalse(gw.response_has_text(b"data: [DONE]\n\n", "text/event-stream", True))

    def test_provider_http_status_and_sse_outcome_are_preserved(self):
        payload = b'{"model":"fallback","messages":[{"role":"user","content":"x"}],"stream":true}'
        with patch.object(gw, "direct_request", new=AsyncMock(return_value=(429, b'{"error":"limited"}', "application/json"))):
            result = __import__("asyncio").run(gw.openrouter_relay(json.loads(payload), "m"))
        self.assertEqual(result[0], 429)
        self.assertEqual(result[4], "hardfail")
        stream = b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\n'
        with patch.object(gw, "direct_request", new=AsyncMock(return_value=(200, stream, "text/event-stream"))):
            result = __import__("asyncio").run(gw.openrouter_relay(json.loads(payload), "m"))
        self.assertEqual(result[0], 200)
        self.assertEqual(result[4], "ok")

    def test_no_provider_cooldown_returns_502_and_logs_request(self):
        class Request:
            method = "POST"
            path = "/v1/responses"
            path_qs = "/v1/responses"
            remote = "127.0.0.1"
            headers = {"Content-Type": "application/json"}
            async def read(self): return b'{"model":"m","input":"hello"}'
        async def run():
            with patch.object(gw, "cfg", {**gw.cfg, "openrouter": {**gw.cfg["openrouter"], "enabled": True}}), \
                 patch.object(gw, "check_auth", return_value=True), patch.object(gw, "primary_healthy", return_value=False), \
                 patch.object(gw, "provider_available", return_value=False), patch.object(gw, "append_log", new=AsyncMock()) as log:
                response = await gw.handle_v1(Request())
                return response, log
        response, log = __import__("asyncio").run(run())
        self.assertEqual(response.status, 502)
        record = log.await_args.args[0]
        self.assertIn("hello", record["request"])
        self.assertTrue(record["fallback_attempts"])
        self.assertTrue(all(x["outcome"] == "cooldown" for x in record["fallback_attempts"]))

    def test_unauthorized_body_is_never_read_or_logged(self):
        class Request:
            method = "POST"
            path = "/v1/responses"
            path_qs = "/v1/responses"
            remote = "127.0.0.1"
            headers = {}
            async def read(self): raise AssertionError("unauthorized body was read")
        async def run():
            with patch.object(gw, "check_auth", return_value=False), patch.object(gw, "append_log", new=AsyncMock()) as log:
                response = await gw.handle_v1(Request())
                return response, log
        response, log = __import__("asyncio").run(run())
        self.assertEqual(response.status, 401)
        self.assertEqual(log.await_args.args[0]["request"], "")

    def test_primary_stream_latency_still_uses_monotonic_clock(self):
        import inspect
        source = inspect.getsource(gw.stream_primary)
        self.assertIn("t0 = time.monotonic()", source)
        self.assertIn("time.monotonic() - t0", source)


    def test_handler_logs_provider_status_and_returns_responses_shape(self):
        class Request:
            method = "POST"
            path = "/v1/responses"
            path_qs = "/v1/responses"
            remote = "127.0.0.1"
            headers = {"Content-Type": "application/json"}
            async def read(self): return b'{"model":"m","input":"hello"}'
        provider_data = json.dumps({"id":"chat-1","model":"fallback","choices":[{"message":{"content":"hello"},"finish_reason":"stop"}]}).encode()
        async def run():
            with patch.object(gw, "cfg", {**gw.cfg, "openrouter": {**gw.cfg["openrouter"], "enabled": True}}), \
                 patch.object(gw, "check_auth", return_value=True), patch.object(gw, "primary_healthy", return_value=False), \
                 patch.object(gw, "provider_available", side_effect=lambda name: name == "openrouter-ling"), \
                 patch.object(gw, "openrouter_relay", new=AsyncMock(return_value=(200, provider_data, "application/json", "direct", "ok", b"{}"))), \
                 patch.object(gw, "mark_provider_result"), patch.object(gw, "append_log", new=AsyncMock()) as log:
                response = await gw.handle_v1(Request())
                return response, log
        response, log = __import__("asyncio").run(run())
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(response.body)["object"], "response")
        attempt = log.await_args.args[0]["fallback_attempts"][0]
        self.assertEqual(attempt, {"provider": "openrouter-ling", "status": 200, "outcome": "ok"})


if __name__ == "__main__":
    unittest.main()
