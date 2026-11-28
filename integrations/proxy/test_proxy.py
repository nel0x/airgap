"""Exercise the real HTTP handler, gateway CLI and response codecs without credentials."""

from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
import errno
from http.client import HTTPConnection
from io import BytesIO, StringIO
import json
import socket
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

from integrations.runtime import IntegrationError
from .redaction import ALIAS, MAX_DEPTH, MAX_NODES, Session
from .server import Handler, Proxy, main
from .stream import StreamingRestore, encode_event, frames


TOKEN = "local-proxy-test-access-token"
PASSWORD = "J7m!Quartz2"


class Response(BytesIO):
    def __init__(self, data: bytes, kind: str = "application/json"):
        super().__init__(data)
        self.status = 200
        self.headers = Message()
        self.headers["Content-Type"] = kind


def local_request(proxy, route, body, headers=None):
    client, server = socket.socketpair()

    def handle():
        with server:
            Handler(server, ("127.0.0.1", 1234), SimpleNamespace(proxy=proxy))

    thread = threading.Thread(target=handle)
    thread.start()
    client.settimeout(10)
    connection = HTTPConnection("local-airgap")
    connection.sock = client
    try:
        connection.request("POST", route, json.dumps(body), headers or {
            "Content-Type": "application/json",
            "Authorization": "Bearer synthetic-provider-key",
        })
        response = connection.getresponse()
        return response.status, response.read(), dict(response.headers)
    finally:
        connection.close()
        thread.join(10)


def make_stream(events):
    return Response(b"".join(encode_event(event["type"], event) for event in events), "text/event-stream")


class ProxyTest(unittest.TestCase):
    def test_claude_omitted_thinking_roundtrips_before_a_masked_tool_result(self):
        block = {"type": "thinking", "thinking": "", "signature": "signed-omitted-thinking"}
        tool = {"type": "tool_use", "id": "toolu_read", "name": "Read", "input": {"file_path": "config.py"}}
        calls = []

        def upstream(request):
            payload = json.loads(request.data)
            calls.append(payload)
            if len(calls) == 1:
                return make_stream([
                    {"type": "content_block_start", "index": 0,
                     "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
                    {"type": "content_block_delta", "index": 0,
                     "delta": {"type": "thinking_delta", "thinking": ""}},
                    {"type": "content_block_delta", "index": 0,
                     "delta": {"type": "signature_delta", "signature": block["signature"]}},
                    {"type": "content_block_stop", "index": 0},
                    {"type": "content_block_start", "index": 1, "content_block": tool},
                    {"type": "content_block_stop", "index": 1},
                    {"type": "message_stop"},
                ])
            self.assertEqual(payload["messages"][1]["content"], [block, tool])
            result = payload["messages"][2]["content"][0]["content"]
            self.assertNotIn(PASSWORD, result)
            alias, = ALIAS.findall(result)
            return Response(json.dumps({"content": [{"type": "text", "text": alias}]}).encode())

        proxy = Proxy(TOKEN, send=upstream)
        path = f"/{TOKEN}/anthropic/work/v1/messages"
        first = {"model": "claude-sonnet-4-6", "max_tokens": 12000,
                 "thinking": {"type": "adaptive", "display": "omitted"},
                 "messages": [{"role": "user", "content": "Read config.py"}]}
        status, _, _ = local_request(proxy, path, first)
        self.assertEqual(status, 200)
        followup = {**first, "messages": first["messages"] + [
            {"role": "assistant", "content": [block, tool]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": tool["id"],
                                         "content": f'DATABASE_PASSWORD = "{PASSWORD}"'}]},
        ]}
        status, answer, _ = local_request(proxy, path, followup)
        self.assertEqual(status, 200, answer)
        self.assertEqual(json.loads(answer)["content"][0]["text"], PASSWORD)

        outside = path.replace("/work/", "/other/")
        status, _, _ = local_request(proxy, outside, followup)
        self.assertEqual(status, 422)
        self.assertEqual(len(calls), 2)

        session = proxy.session(proxy.route(path, "POST"))
        for changed in ({**block, "thinking": "untrusted text"}, {**block, "signature": ""}):
            with self.assertRaisesRegex(IntegrationError, "outside this protected session"):
                session.sanitize("anthropic", {"messages": [{"role": "assistant", "content": [changed]}]})
        extra = {**block, "data": "untrusted opaque data"}
        checked, _ = session.sanitize("anthropic", {"messages": [{"role": "assistant", "content": [extra]}]})
        self.assertEqual(checked["messages"][0]["content"][0], block)

    def test_claude_token_budget_is_preserved_while_tool_text_is_masked(self):
        def upstream(request):
            body = json.loads(request.data)
            self.assertEqual(body["max_tokens"], 12000)
            self.assertEqual(body["thinking"]["budget_tokens"], 4096)
            output = body["messages"][0]["content"][0]["content"]
            self.assertNotIn(PASSWORD, output)
            self.assertRegex(output, ALIAS)
            return Response(b'{"status":"ok"}')

        payload = {
            "max_tokens": 12000,
            "thinking": {"type": "enabled", "budget_tokens": 4096},
            "messages": [{"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_1", "content": f'DATABASE_PASSWORD = "{PASSWORD}"'}
            ]}],
        }
        status, answer, _ = local_request(Proxy(TOKEN, send=upstream), f"/{TOKEN}/anthropic/work/v1/messages", payload)
        self.assertEqual(status, 200, answer)

    def test_numeric_fields_are_not_replaced_by_substrings_of_previous_secrets(self):
        session = Session()
        session.aliases["AGP_" + "a" * 32] = "12"
        payload = {
            "max_tokens": 12000,
            "tools": [{"name": "Read", "input_schema": {"type": "object", "properties": {
                "limit": {"type": "integer", "maximum": 12000},
            }}}],
            "messages": [{"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_1", "name": "Read", "input": {"limit": 12000}}
            ]}],
        }
        result, _ = session.sanitize("anthropic", payload)
        self.assertEqual(result, payload)

    def test_known_secret_in_a_numeric_tool_argument_still_blocks(self):
        proxy = Proxy(TOKEN, send=lambda _: self.fail("Unexpected upstream call"))
        path = f"/{TOKEN}/anthropic/work/v1/messages"
        proxy.session(proxy.route(path, "POST")).aliases["AGP_" + "a" * 32] = "12000"
        payload = {"messages": [{"role": "assistant", "content": [
            {"type": "tool_use", "id": "toolu_1", "name": "Lookup", "input": {"max_tokens": 12000}}
        ]}]}
        status, answer, _ = local_request(proxy, path, payload)
        self.assertEqual(status, 422)
        self.assertIn(b"sensitive numeric value", answer)
        self.assertNotIn(b"12000", answer)

    def test_nested_tool_data_with_a_protocol_like_key_is_masked_in_both_adapters(self):
        email = "amelia.carter@mailbox.org"
        for provider in ("anthropic", "openai"):
            with self.subTest(provider=provider):
                if provider == "anthropic":
                    path = f"/{TOKEN}/anthropic/work/v1/messages"
                    payload = {"messages": [{"role": "assistant", "content": [
                        {"type": "tool_use", "id": "toolu_1", "name": "Lookup", "input": {"name": email}}
                    ]}]}
                else:
                    path = f"/{TOKEN}/openai/work/v1/responses"
                    payload = {"input": [{"type": "function_call", "call_id": "call_1", "name": "Lookup",
                                           "arguments": json.dumps({"name": email})}]}

                def upstream(request):
                    self.assertNotIn(email, request.data.decode())
                    outbound = json.loads(request.data)
                    if provider == "anthropic":
                        tool = outbound["messages"][0]["content"][0]
                        arguments = tool["input"]
                    else:
                        tool = outbound["input"][0]
                        arguments = json.loads(tool["arguments"])
                    self.assertEqual(tool["name"], "Lookup")
                    self.assertRegex(arguments["name"], ALIAS)
                    return Response(b'{"status":"ok"}')

                status, answer, _ = local_request(Proxy(TOKEN, send=upstream), path, payload)
                self.assertEqual(status, 200, answer)

    def test_known_secret_equal_to_a_protocol_word_masks_only_content(self):
        session = Session()
        alias = "AGP_" + "a" * 32
        session.aliases[alias] = "text"
        payload = {"messages": [{"role": "user", "content": [{"type": "text", "text": "Found: text"}]}]}
        result, _ = session.sanitize("anthropic", payload)
        self.assertEqual(result["messages"][0]["content"][0], {"type": "text", "text": "Found: " + alias})

    def test_sensitive_structural_identifiers_still_block_the_request(self):
        proxy = Proxy(TOKEN, send=lambda _: self.fail("Unexpected upstream call"))
        path = f"/{TOKEN}/anthropic/work/v1/messages"
        raw = "amelia.carter@mailbox.org"
        payload = {"messages": [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": raw, "content": "A safe result."}
        ]}]}
        status, answer, _ = local_request(proxy, path, payload)
        self.assertEqual(status, 422)
        self.assertIn(b"tool_use_id", answer)
        self.assertNotIn(raw.encode(), answer)

    def test_large_claude_tool_schemas_are_preserved_and_tool_results_are_masked(self):
        properties = {
            f"field_{i}": {"type": "string", "description": "A plain text argument.", "default": ""}
            for i in range(42)
        }
        declarations = [
            {"name": f"read_table_{i}", "description": "Read one local table.",
             "input_schema": {"type": "object", "properties": properties}}
            for i in range(24)
        ]

        def upstream(request):
            payload = json.loads(request.data)
            self.assertEqual(payload["tools"], declarations)
            result = payload["messages"][0]["content"][0]["content"]
            alias, = ALIAS.findall(result)
            self.assertNotIn(PASSWORD, result)
            return Response(json.dumps({"content": [{"text": alias}]}).encode())

        proxy = Proxy(TOKEN, send=upstream)
        payload = {
            "model": "claude-sonnet-4-6", "max_tokens": 512, "tools": declarations,
            "messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1",
                         "content": f'DATABASE_PASSWORD = "{PASSWORD}"'}]}],
        }
        status, answer, _ = local_request(proxy, f"/{TOKEN}/anthropic/work/v1/messages", payload)
        self.assertEqual(status, 200, answer)
        self.assertEqual(json.loads(answer)["content"][0]["text"], PASSWORD)

    def test_depth_and_node_limits_report_distinct_errors_without_forwarding(self):
        proxy = Proxy(TOKEN, send=lambda _: self.fail("Unexpected upstream call"))
        path = f"/{TOKEN}/anthropic/work/v1/messages"
        nested = {}
        for _ in range(MAX_DEPTH + 1):
            nested = {"nested": nested}
        for value, detail in ((nested, b"nesting limit"), ([None] * MAX_NODES, b"node limit")):
            with self.subTest(detail=detail):
                data = {"messages": [{"role": "user", "content": "Hello"}], "metadata": {"fixture": value}}
                status, answer, _ = local_request(proxy, path, data)
                self.assertEqual(status, 422)
                self.assertIn(detail, answer)

    def test_auto_port_prints_kernel_assigned_port_in_both_urls(self):
        server = MagicMock()
        server.server_address = ("127.0.0.1", 41321)
        out = StringIO()
        with patch.object(sys, "argv", ["server", "--port", "0"]), patch.dict(
            "os.environ", {"AIRGAP_PROXY_TOKEN": TOKEN},
        ), patch("integrations.proxy.server.ThreadingHTTPServer", return_value=server) as listen, redirect_stdout(out):
            self.assertEqual(main(), 0)
        self.assertEqual(listen.call_args.args[0], ("127.0.0.1", 0))
        self.assertIn(f"http://127.0.0.1:41321/{TOKEN}/anthropic/work", out.getvalue())
        self.assertIn(f"http://127.0.0.1:41321/{TOKEN}/openai/work/v1", out.getvalue())

    def test_busy_port_gives_a_recovery_command(self):
        out = StringIO()
        busy = OSError(errno.EADDRINUSE, "Address already in use")
        with patch.object(sys, "argv", ["server"]), patch(
            "integrations.proxy.server.ThreadingHTTPServer", side_effect=busy,
        ), redirect_stderr(out):
            self.assertEqual(main(), 1)
        self.assertIn("8765", out.getvalue())
        self.assertIn("--port 0", out.getvalue())

    def test_status_confirms_forwarding_without_logging_sensitive_values(self):
        log = StringIO()
        proxy = Proxy(TOKEN, send=lambda _: Response(b'{"status":"ok"}'), status=True)
        with redirect_stderr(log):
            status, _, _ = local_request(proxy, f"/{TOKEN}/openai/work/v1/responses",
                                         {"input": f'DATABASE_PASSWORD = "{PASSWORD}"'})
        self.assertEqual(status, 200)
        self.assertEqual(log.getvalue(), "[airgap] openai: forwarding request (placeholders=1)\n")

    def test_tool_result_is_masked_before_later_model_request_and_restored_in_both_streams(self):
        for provider, endpoint in (("openai", "/v1/responses"), ("anthropic", "/v1/messages")):
            with self.subTest(provider=provider):
                seen = []

                def upstream(request):
                    document = json.loads(request.data)
                    seen.append(document)
                    self.assertNotIn(PASSWORD, request.data.decode())
                    self.assertEqual(request.get_header("Authorization"), "Bearer synthetic-provider-key")
                    aliases = ALIAS.findall(request.data.decode())
                    if not aliases:
                        return Response(b'{"status":"ok"}')
                    alias = aliases[0]
                    self.assertEqual(set(aliases), {alias})
                    first, last = alias[:15], alias[15:]
                    if provider == "openai":
                        return make_stream([
                            {"type": "response.output_text.delta", "output_index": 0,
                             "content_index": 0, "delta": "Found " + first, "sequence_number": 2},
                            {"type": "response.output_text.delta", "output_index": 0,
                             "content_index": 0, "delta": last, "sequence_number": 3},
                            {"type": "response.output_text.done", "output_index": 0,
                             "content_index": 0, "text": "Found " + alias, "sequence_number": 4},
                            {"type": "response.completed", "response": {"output": [{"text": "Found " + alias}]},
                             "sequence_number": 5},
                        ])
                    return make_stream([
                        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Found " + first}},
                        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": last}},
                        {"type": "content_block_stop", "index": 0},
                        {"type": "message_stop"},
                    ])

                proxy = Proxy(TOKEN, send=upstream)
                path = f"/{TOKEN}/{provider}/work{endpoint}"
                if provider == "openai":
                    first = {"model": "gpt-5.4", "input": "Fix the login bug."}
                    followup = {"model": "gpt-5.4", "input": [
                        {"type": "function_call_output", "call_id": "call_1",
                         "output": f'DATABASE_PASSWORD = "{PASSWORD}"'}]}
                else:
                    first = {"model": "claude-sonnet-4-6", "max_tokens": 512,
                             "messages": [{"role": "user", "content": "Fix the login bug."}]}
                    followup = {**first, "messages": [{"role": "user", "content": [{
                        "type": "tool_result", "tool_use_id": "toolu_1",
                        "content": f'DATABASE_PASSWORD = "{PASSWORD}"'}]}]}
                self.assertEqual(local_request(proxy, path, first)[0], 200)
                self.assertEqual(seen[0], first)
                status, answer, _ = local_request(proxy, path, followup)
                self.assertEqual(status, 200)
                self.assertNotIn(b"AGP_", answer)
                messages = [json.loads(data) for _, data in frames(BytesIO(answer))]
                if provider == "openai":
                    self.assertEqual("".join(item.get("delta", "") for item in messages), f"Found {PASSWORD}")
                    self.assertEqual([item["sequence_number"] for item in messages], [0, 1, 2, 3])
                else:
                    self.assertEqual("".join(item.get("delta", {}).get("text", "") for item in messages),
                                     f"Found {PASSWORD}")
                alias, = ALIAS.findall(json.dumps(seen[1]))
                self.assertEqual(local_request(proxy, path, followup)[0], 200)
                self.assertIn(alias, json.dumps(seen[2]))
                other = path.replace("/work/", "/other/")
                self.assertEqual(local_request(proxy, other, followup)[0], 200)
                self.assertNotIn(alias, json.dumps(seen[3]))
                self.assertEqual(local_request(proxy, path, seen[1])[0], 200)
                self.assertIn(alias, json.dumps(seen[4]))

    def test_blocked_inputs_do_not_reach_provider(self):
        proxy = Proxy(TOKEN, send=lambda _: self.fail("Unexpected upstream call"))
        endpoint = f"/{TOKEN}/openai/work/v1/responses"
        for key, value in [
            ("previous_response_id", "untrusted-server-state"),
            ("tools", [{"type": "mcp"}]),
            ("input", [{"type": "input_image", "image_url": "data:image/png;base64,opaque"}]),
            ("input", "Read AGP_" + "a" * 32),
        ]:
            with self.subTest(key=key):
                self.assertEqual(local_request(proxy, endpoint, {"model": "gpt-5.4", "input": "Hi", key: value})[0], 422)
        self.assertEqual(local_request(proxy, endpoint.replace(TOKEN, "wrong"), {"input": "Hi"})[0], 404)

    def test_code_in_a_tool_result_masks_split_literals_and_restores_json(self):
        def upstream(request):
            payload = json.loads(request.data)
            code = payload["input"][0]["output"]
            self.assertNotIn("Fjord7", code)
            self.assertNotIn("Moos!", code)
            first, second = ALIAS.findall(code)
            return Response(json.dumps({"output": [{"content": [{"text": first + second}]}]}).encode())

        proxy = Proxy(TOKEN, send=upstream)
        path = f"/{TOKEN}/openai/work/v1/responses"
        data = {"input": [{"type": "function_call_output", "call_id": "call_1",
                           "output": 'a = "Fjord7"\nb = "Moos!"\npassword = a + b\n'}]}
        status, answer, _ = local_request(proxy, path, data)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(answer)["output"][0]["content"][0]["text"], "Fjord7Moos!")

    def test_numbered_file_listing_from_claude_read_tool_is_masked_with_gutters_kept(self):
        source = 'a = "Fjord7"\nb = "Moos!"\npassword = a + b\n\nretries = 2'
        for sep in ("\t", "→"):
            listing = "\n".join(f"{i:>6}{sep}{line}" for i, line in enumerate(source.split("\n"), 1))
            listing += "\n\n<system-reminder>\nnote appended by the client\n</system-reminder>\n"
            payload = {"model": "claude", "max_tokens": 10, "messages": [{"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_1", "content": [{"type": "text", "text": listing}]},
            ]}]}
            with self.subTest(separator=sep):
                masked, aliases = Session().sanitize("anthropic", payload)
                text = masked["messages"][0]["content"][0]["content"][0]["text"]
                self.assertNotIn("Fjord7", text)
                self.assertNotIn("Moos!", text)
                self.assertEqual(sorted(aliases.values()), ["Fjord7", "Moos!"])
                self.assertEqual(text.count("\n"), listing.count("\n"))
                self.assertTrue(text.startswith(f"     1{sep}a = \"AGP_"))
                self.assertIn(f"     5{sep}retries = 2\n", text)

    def test_show_placeholders_keeps_aliases_in_reply_text_but_restores_tool_calls(self):
        seen = []

        def upstream(request):
            body = request.data.decode()
            seen.append(json.loads(body))
            self.assertNotIn(PASSWORD, body)
            alias, = set(ALIAS.findall(body))
            edit = json.dumps({"old_string": alias, "new_string": "x"})
            if len(seen) == 1:
                return make_stream([
                    {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Value " + alias[:9]}},
                    {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": alias[9:]}},
                    {"type": "content_block_stop", "index": 0},
                    {"type": "content_block_start", "index": 1,
                     "content_block": {"type": "tool_use", "id": "toolu_2", "name": "Edit", "input": {}}},
                    {"type": "content_block_delta", "index": 1,
                     "delta": {"type": "input_json_delta", "partial_json": edit[:20]}},
                    {"type": "content_block_delta", "index": 1,
                     "delta": {"type": "input_json_delta", "partial_json": edit[20:]}},
                    {"type": "content_block_stop", "index": 1},
                    {"type": "message_stop"},
                ])
            return Response(json.dumps({"content": [
                {"type": "text", "text": "Still " + alias},
                {"type": "tool_use", "id": "toolu_3", "name": "Edit", "input": {"old_string": alias}},
            ]}).encode())

        proxy = Proxy(TOKEN, send=upstream, show_placeholders=True)
        path = f"/{TOKEN}/anthropic/work/v1/messages"
        request = {"model": "claude", "max_tokens": 64, "messages": [{"role": "user", "content": [{
            "type": "tool_result", "tool_use_id": "toolu_1", "content": f'DATABASE_PASSWORD = "{PASSWORD}"'}]}]}
        status, answer, _ = local_request(proxy, path, request)
        self.assertEqual(status, 200)
        events = [json.loads(data) for _, data in frames(BytesIO(answer))]
        text = "".join(e.get("delta", {}).get("text", "") for e in events)
        arguments = "".join(e.get("delta", {}).get("partial_json", "") for e in events)
        alias, = ALIAS.findall(text)
        self.assertNotIn(PASSWORD, text)
        self.assertEqual(json.loads(arguments)["old_string"], PASSWORD)

        # The client sends the reply back: placeholder text and a tool call with the real value.
        followup = {**request, "messages": request["messages"] + [{"role": "assistant", "content": [
            {"type": "text", "text": text},
            {"type": "tool_use", "id": "toolu_2", "name": "Edit", "input": json.loads(arguments)},
        ]}]}
        status, answer, _ = local_request(proxy, path, followup)
        self.assertEqual(status, 200)
        self.assertEqual(set(ALIAS.findall(json.dumps(seen[1]))), {alias})
        content = json.loads(answer)["content"]
        self.assertEqual(content[0]["text"], "Still " + alias)
        self.assertEqual(content[1]["input"]["old_string"], PASSWORD)

    def test_search_hits_from_grep_tool_are_masked_with_prefixes_kept(self):
        hits = 'cfg/config.py:1:a = "Fjord7"\ncfg/config.py:2:b = "Moos!"\ncfg/config.py:3:password = a + b'
        payload = {"model": "claude", "max_tokens": 10, "messages": [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_1", "content": hits},
        ]}]}
        masked, aliases = Session().sanitize("anthropic", payload)
        text = masked["messages"][0]["content"][0]["content"]
        self.assertEqual(sorted(aliases.values()), ["Fjord7", "Moos!"])
        self.assertTrue(text.startswith('cfg/config.py:1:a = "AGP_'))
        self.assertTrue(text.endswith("cfg/config.py:3:password = a + b"))

    def test_streamed_json_arguments_stay_valid_when_original_contains_quotes(self):
        alias = "AGP_" + "a" * 32
        raw = 'hello"world\\'
        restore = StreamingRestore("anthropic", {alias: raw})
        source = make_stream([
            {"type": "content_block_delta", "index": 0,
             "delta": {"type": "input_json_delta", "partial_json": '{"target":"' + alias[:10]}},
            {"type": "content_block_delta", "index": 0,
             "delta": {"type": "input_json_delta", "partial_json": alias[10:] + '"}'}},
            {"type": "content_block_stop", "index": 0},
            {"type": "message_stop"},
        ])
        values = [json.loads(data) for _, data in frames(BytesIO(b"".join(restore.stream(source))))]
        merged = "".join(item.get("delta", {}).get("partial_json", "") for item in values)
        self.assertEqual(json.loads(merged), {"target": raw})

    def test_provider_reasoning_replays_only_after_the_same_proxy_session_observed_it(self):
        session = Session()
        block = {"type": "thinking", "thinking": "signed text", "signature": "signed-by-provider"}
        request = {"messages": [{"role": "assistant", "content": [block]}]}
        with self.assertRaisesRegex(IntegrationError, "outside this protected session"):
            session.sanitize("anthropic", request)
        stream = make_stream([
            {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": block["thinking"]}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": block["signature"]}},
            {"type": "content_block_stop", "index": 0},
            {"type": "message_stop"},
        ])
        list(StreamingRestore("anthropic", {}, session.remember).stream(stream))
        self.assertEqual(session.sanitize("anthropic", request)[0], request)

        reason = {"type": "reasoning", "encrypted_content": "opaque-ciphertext", "summary": []}
        openai_request = {"input": [reason], "include": ["reasoning.encrypted_content"]}
        with self.assertRaisesRegex(IntegrationError, "outside this protected session"):
            session.sanitize("openai", openai_request)
        session.remember(reason)
        self.assertEqual(session.sanitize("openai", openai_request)[0], openai_request)

    def test_gateway_failure_blocks_instead_of_sending_the_original(self):
        proxy = Proxy(TOKEN, send=lambda _: self.fail("Unexpected upstream call"))
        endpoint = f"/{TOKEN}/openai/work/v1/responses"
        with patch("integrations.proxy.redaction.gateway", side_effect=IntegrationError("AirGap failed.")):
            status, _, _ = local_request(proxy, endpoint, {"input": PASSWORD})
        self.assertEqual(status, 422)

    def test_rate_limit_preserves_numeric_retry_delay_and_hides_upstream_body(self):
        def upstream(request):
            headers = Message()
            headers["Retry-After"] = "4"
            raise HTTPError(request.full_url, 429, "test", headers, BytesIO(b"upstream reflected raw data"))

        proxy = Proxy(TOKEN, send=upstream)
        status, body, headers = local_request(proxy, f"/{TOKEN}/openai/work/v1/responses", {"input": "Hi"})
        self.assertEqual(status, 429)
        self.assertEqual(headers["Retry-After"], "4")
        self.assertNotIn(b"upstream reflected raw data", body)


if __name__ == "__main__":
    unittest.main()
