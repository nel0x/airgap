"""Run the optional AirGap model proxy on loopback."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import dataclass
import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import secrets
import sys
import threading
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from integrations.runtime import IntegrationError, mellum_settings
from .redaction import ALIAS, Session
from .stream import Restore, StreamingRestore, encode_event


MAX_BODY = 1_000_000
MAX_SESSIONS = 32
UPSTREAMS = {"anthropic": "https://api.anthropic.com", "openai": "https://api.openai.com"}
INFERENCE = {"anthropic": {"/v1/messages", "/v1/messages/count_tokens"}, "openai": {"/v1/responses"}}
HEADERS = {
    "anthropic": {"authorization", "x-api-key", "anthropic-version", "anthropic-beta"},
    "openai": {"authorization", "openai-organization", "openai-project", "openai-beta"},
}
NAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")


class Rejected(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def upstream(request: Request):
    return build_opener(NoRedirect()).open(request, timeout=90)


def json_bytes(payload) -> bytes:
    return json.dumps(payload, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode()


def strict_object(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field.")
    return result


@dataclass(frozen=True)
class Route:
    provider: str
    namespace: str
    endpoint: str
    query: str


class Proxy:
    def __init__(self, token: str, mellum: bool = False, send=upstream, *, status: bool = False,
                 show_placeholders: bool = False) -> None:
        self.token = token
        self.mellum = mellum
        self.send = send
        self.status = status
        self.show_placeholders = show_placeholders
        self.lock = threading.Lock()
        self.sessions: dict[tuple[str, str], Session] = {}

    def route(self, target: str, method: str) -> Route:
        path = urlsplit(target)
        bits = path.path.split("/", maxsplit=4)
        if (path.scheme or path.netloc or path.fragment or len(bits) != 5 or not bits[1].isascii()
                or not secrets.compare_digest(bits[1], self.token)):
            raise Rejected(404, "Unknown proxy route.")
        _, _, provider, namespace, endpoint = bits
        endpoint = "/" + endpoint
        if provider not in UPSTREAMS or not NAME.fullmatch(namespace):
            raise Rejected(404, "Unknown proxy route.")
        if path.query and not (provider == "anthropic" and path.query in ("beta=true", "beta=false")
                               and method == "POST"):
            raise Rejected(400, "Unexpected query parameters.")
        if not (
            (method == "POST" and endpoint in INFERENCE[provider])
            or (method == "GET" and endpoint == "/v1/models")
            or (method == "HEAD" and provider == "anthropic" and endpoint == "/api/hello")
        ):
            raise Rejected(404, "Unsupported provider endpoint.")
        return Route(provider, namespace, endpoint, path.query)

    def session(self, route: Route) -> Session:
        key = (route.provider, route.namespace)
        with self.lock:
            if key not in self.sessions:
                if len(self.sessions) >= MAX_SESSIONS:
                    raise Rejected(429, "The local proxy has reached its session limit.")
                self.sessions[key] = Session()
            return self.sessions[key]

    def request(self, route: Route, method: str, headers: Mapping[str, str], body: bytes | None):
        forwarded = {name: value for name, value in headers.items() if name.lower() in HEADERS[route.provider]}
        forwarded["Accept-Encoding"] = "identity"
        forwarded["Accept"] = "application/json, text/event-stream"
        if not any(name.lower() in ("authorization", "x-api-key") for name in forwarded):
            raise Rejected(401, "The provider credential is required.")
        aliases = {}
        if body is not None:
            try:
                obj = json.loads(body, object_pairs_hook=strict_object)
                if not isinstance(obj, dict):
                    raise ValueError("The request must be a JSON object.")
            except (ValueError, RecursionError) as exc:
                raise Rejected(400, "Invalid JSON request.") from exc
            try:
                masked, aliases = self.session(route).sanitize(route.provider, obj, self.mellum)
                body = json_bytes(masked)
            except IntegrationError as exc:
                if self.status:
                    print(f"[airgap] {route.provider}: blocked before forwarding (status=422)",
                          file=sys.stderr, flush=True)
                raise Rejected(422, str(exc)) from exc
            except (ValueError, OSError, RecursionError) as exc:
                raise Rejected(502, "AirGap could not safely prepare the request.") from exc
            forwarded["Content-Type"] = "application/json"
            if self.status:
                count = len(ALIAS.findall(body.decode()))
                print(f"[airgap] {route.provider}: forwarding request (placeholders={count})",
                      file=sys.stderr, flush=True)
        url = UPSTREAMS[route.provider] + route.endpoint + ("?" + route.query if route.query else "")
        return self.send(Request(url, data=body, headers=forwarded, method=method)), aliases


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AirGap"
    sys_version = ""

    def log_message(self, format: str, *args) -> None:
        # Request paths contain the local access token.
        pass

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(100)

    def reply(self, status: int, data: bytes, retry_after: str = "") -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        if re.fullmatch(r"[0-9]{1,6}", retry_after):
            self.send_header("Retry-After", retry_after)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def read_body(self) -> bytes:
        lengths = self.headers.get_all("Content-Length", [])
        if (self.headers.get("Transfer-Encoding") or self.headers.get("Content-Encoding")
                or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,9}", lengths[0])):
            raise Rejected(400, "A bounded uncompressed JSON request is required.")
        if self.headers.get_content_type() != "application/json":
            raise Rejected(415, "Expected application/json.")
        length = int(lengths[0])
        if not 0 < length <= MAX_BODY:
            raise Rejected(413, "The request body is outside the supported size.")
        data = self.rfile.read(length)
        if len(data) != length:
            raise Rejected(400, "The request body was truncated.")
        return data

    def proxy(self) -> None:
        self.close_connection = True
        try:
            if self.headers.get("Origin"):
                raise Rejected(403, "This proxy is available to local CLI clients.")
            route = self.server.proxy.route(self.path, self.command)
            if self.command == "HEAD":
                self.reply(204, b"")
                return
            payload = self.read_body() if self.command == "POST" else None
            response, aliases = self.server.proxy.request(route, self.command, self.headers, payload)
            with response:
                if response.headers.get("Content-Encoding") not in (None, "identity"):
                    raise Rejected(502, "Unsupported provider response encoding.")
                kind = response.headers.get_content_type()
                remember = self.server.proxy.session(route).remember if payload is not None else lambda data: None
                if kind == "text/event-stream":
                    self.write_stream(route.provider, response, aliases, remember)
                elif kind == "application/json":
                    data = response.read(MAX_BODY + 1)
                    if len(data) > MAX_BODY:
                        raise Rejected(502, "The provider response exceeded the limit.")
                    document = json.loads(data)
                    remember(document)
                    restored = Restore(aliases, not self.server.proxy.show_placeholders).value(document)
                    self.reply(response.status, json_bytes(restored))
                else:
                    raise Rejected(502, "Unsupported provider response format.")
        except Rejected as exc:
            self.reply(exc.status, json_bytes({"error": {"message": str(exc)}}))
        except HTTPError as exc:
            status = exc.code if 400 <= exc.code < 600 else 502
            retry_after = exc.headers.get("Retry-After", "") if exc.headers else ""
            exc.close()
            self.reply(status, json_bytes({"error": {"message": f"The upstream provider returned HTTP {status}."}}),
                       retry_after)
        except (BrokenPipeError, ConnectionResetError):
            return
        except (IntegrationError, URLError, OSError, UnicodeError, ValueError, RecursionError):
            self.reply(502, json_bytes({"error": {"message": "The proxy could not complete the provider request."}}))

    do_POST = do_GET = do_HEAD = proxy

    def write_stream(self, provider: str, response, aliases: dict[str, str], remember) -> None:
        self.send_response(response.status)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            text = not self.server.proxy.show_placeholders
            for event in StreamingRestore(provider, aliases, remember, text).stream(response):
                self.wfile.write(event)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            return
        except (IntegrationError, OSError, UnicodeError, ValueError, RecursionError):
            error = {"type": "error", "error": {"message": "The proxy stopped an unsupported or incomplete stream."}}
            try:
                self.wfile.write(encode_event("error", error))
                self.wfile.flush()
            except OSError:
                return


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765, help="Loopback port. Use 0 for a free port.")
    parser.add_argument("--status", action="store_true", help="Show provider and placeholder counts for outgoing requests.")
    parser.add_argument("--gateway-mellum", action="store_true")
    parser.add_argument("--show-placeholders", action="store_true",
                        help="Keep AGP_ placeholders in reply text; restore real values only in tool calls.")
    args = parser.parse_args()
    token = os.environ.get("AIRGAP_PROXY_TOKEN") or secrets.token_urlsafe(24)
    if not NAME.fullmatch(token) or len(token) < 24:
        parser.error("AIRGAP_PROXY_TOKEN must contain at least 24 URL-safe characters.")
    if not 0 <= args.port <= 65535:
        parser.error("The port must be between 0 and 65535.")
    if args.gateway_mellum and "MELLUM_KEY" not in mellum_settings():
        parser.error("Set MELLUM_KEY (environment or the repo's .env) to enable gateway classification with Mellum2.")
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            print(f"Port {args.port} is already in use. Restart with --port 0 or choose another port.",
                  file=sys.stderr)
        else:
            print(f"Cannot start the loopback proxy: {exc}", file=sys.stderr)
        return 1
    server.proxy = Proxy(token, args.gateway_mellum, status=args.status, show_placeholders=args.show_placeholders)
    with server:
        base = f"http://127.0.0.1:{server.server_address[1]}/{token}"
        print(f"Claude Code base URL: {base}/anthropic/work", flush=True)
        print(f"Codex base URL:       {base}/openai/work/v1", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
