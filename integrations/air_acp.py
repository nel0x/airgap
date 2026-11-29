"""ACP v1 stdio agent for JetBrains Air: a coding agent behind AirGap on a masked shadow workspace.

Per ACP session, AirGap sanitizes the whole workspace into a private shadow copy on the first prompt.
The downstream agent (Claude Code) works only in that copy. After every turn AirGap restores the files
the agent changed and writes them into the real workspace, which Air shows as diffs. Files the user
changes between turns are masked again before the next turn.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import threading
from urllib.parse import unquote, urlsplit
import uuid

from downstream import AGENTS, TOOL_KINDS, make_agent
from runtime import Cancelled, IntegrationError, mellum_settings
from shadow import ShadowWorkspace


def use_mellum(mode: str) -> bool:
    """auto: Mellum2 classifies inside AirGap whenever a key is available (environment or .env)."""
    if mode == "on":
        return True
    return mode == "auto" and "MELLUM_KEY" in mellum_settings()


class RpcError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def text_content(text: str) -> dict:
    return {"type": "content", "content": {"type": "text", "text": text}}


def readable(data: bytes | None) -> str | None:
    return None if data is None else data.decode("utf-8", "replace")


class Session:
    def __init__(self, session_id: str, cwd: Path, args: argparse.Namespace) -> None:
        self.id = session_id
        self.cwd = cwd
        self.mellum = use_mellum(args.mellum)
        self.shadow = ShadowWorkspace(cwd, mellum=self.mellum)
        self.agent = make_agent(args.agent, args.binary, args.turn_timeout)
        self.turns = 0

    def close(self) -> None:
        self.shadow.close()


class Bridge:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.initialized = False
        self.sessions: dict[str, Session] = {}
        self.active: dict[str, threading.Event] = {}
        self.lock = threading.Lock()
        self.output = threading.Lock()

    # Wire ------------------------------------------------------------------------------------------

    def send(self, **message) -> None:
        wire = json.dumps({"jsonrpc": "2.0", **message}, ensure_ascii=True)
        with self.output:
            sys.stdout.write(wire + "\n")
            sys.stdout.flush()

    def notify(self, session_id: str, update: dict) -> None:
        self.send(method="session/update", params={"sessionId": session_id, "update": update})

    def message(self, session_id: str, text: str) -> None:
        if text:
            self.notify(session_id, {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}})

    def tool(self, session_id: str, tool_id: str, *, title: str | None = None, kind: str | None = None,
             status: str, content: list | None = None, locations: list | None = None) -> None:
        update = {"sessionUpdate": "tool_call" if title is not None else "tool_call_update",
                  "toolCallId": tool_id, "status": status}
        if title is not None:
            update.update(title=title, kind=kind or "other")
        if content is not None:
            update["content"] = content
        if locations is not None:
            update["locations"] = locations
        self.notify(session_id, update)

    # Display: the user reads real values and real paths unless the demo asks for placeholders ----------

    def real_paths(self, session: Session, text: str) -> str:
        shadow = str(session.shadow.path)
        for prefix in (shadow, shadow.removeprefix("/private")):
            text = text.replace(prefix, str(session.cwd))
        return text

    def display(self, session: Session, text: str) -> str:
        text = self.real_paths(session, text)
        return text if self.args.show_placeholders else session.shadow.restore_text(text)

    def real_location(self, session: Session, value) -> Path | None:
        if not isinstance(value, str) or not value:
            return None
        path = Path(value)
        for base in (session.shadow.path, Path(str(session.shadow.path).removeprefix("/private"))):
            try:
                return session.cwd / path.relative_to(base)
            except ValueError:
                continue
        return None

    # Prompt ----------------------------------------------------------------------------------------

    def prompt_text(self, session: Session, parts) -> str:
        if not isinstance(parts, list) or not parts:
            raise RpcError(-32602, "Send a prompt.")
        pieces = []
        for part in parts:
            kind = part.get("type") if isinstance(part, dict) else None
            if kind == "text" and isinstance(part.get("text"), str):
                pieces.append(part["text"])
            elif kind in ("resource_link", "resource"):
                resource = part.get("resource") if kind == "resource" else part
                uri = resource.get("uri") if isinstance(resource, dict) else None
                path = Path(unquote(urlsplit(uri).path)) if isinstance(uri, str) else None
                try:
                    name = path.relative_to(session.cwd).as_posix() if path else "attachment"
                except ValueError:
                    name = path.name if path else "attachment"
                body = resource.get("text") if isinstance(resource, dict) else None
                pieces.append(f"Referenced file: {name}" + (f"\n```\n{body}\n```" if isinstance(body, str) else ""))
            else:
                raise RpcError(-32602, "AirGap accepts text prompts and file references.")
        return "\n\n".join(pieces)

    def run(self, request_id, session: Session, parts, cancel: threading.Event) -> None:
        sid, shadow = session.id, session.shadow
        session.turns += 1
        prefix = f"t{session.turns}"
        response = {"result": {"stopReason": "end_turn"}}
        agent_started = False
        try:
            text = self.prompt_text(session, parts)
            if not shadow.started:
                classifier = ("Mellum2 judges unclear candidates" if session.mellum
                              else "local rules only; unclear candidates are masked")
                header = f"Workspace: {session.cwd}\nDetection: {classifier}"
                self.tool(sid, f"{prefix}-mask", title="AirGap: mask workspace", kind="other", status="in_progress",
                          content=[text_content(header)])
                stats = shadow.start(cancel=cancel)
                self.tool(sid, f"{prefix}-mask", status="completed", content=[text_content(
                    f"{header}\n"
                    f"Masked shadow copy ready: {stats.files} text files, {stats.masked_files} with masked "
                    f"values, {stats.values} distinct values replaced, {stats.skipped} paths left out "
                    "(binary files, VCS data, dependencies, editor and agent settings)."
                )])
            else:
                changed = shadow.resync(cancel=cancel)
                if changed:
                    self.tool(sid, f"{prefix}-resync", title=f"AirGap: re-mask {len(changed)} changed file(s)",
                              kind="other", status="completed",
                              content=[text_content("\n".join(changed[:50]))])
            masked = shadow.mask_prompt(text, cancel=cancel)
            if self.args.show_request:
                self.message(sid, f"**Masked prompt sent to the agent**\n\n```text\n{masked}\n```\n\n")
            agent_started = True
            seen = []  # the reply exactly as the model wrote it, with placeholders
            for event in session.agent.turn(shadow.path, masked, cancel):
                if event.kind == "text":
                    seen.append(self.real_paths(session, event.text))
                    self.message(sid, self.display(session, event.text))
                elif event.kind == "tool":
                    target = event.input.get("file_path") or event.input.get("path")
                    location = self.real_location(session, target)
                    detail = (location.relative_to(session.cwd).as_posix() if location
                              else str(event.input.get("pattern") or ""))
                    self.tool(sid, f"{prefix}-{event.id}", title=self.display(session, f"{event.name} {detail}".strip()),
                              kind=TOOL_KINDS.get(event.name, "other"), status="in_progress",
                              locations=[{"path": str(location)}] if location else None)
                elif event.kind == "tool_done":
                    self.tool(sid, f"{prefix}-{event.id}", status="failed" if event.error else "completed")
            self.evidence(session, prefix, "".join(seen))
        except Cancelled:
            response = {"result": {"stopReason": "cancelled"}}
        except RpcError as exc:
            response = {"error": {"code": exc.code, "message": str(exc)}}
        except (IntegrationError, OSError, UnicodeError, ValueError) as exc:
            response = {"error": {"code": -32603, "message": str(exc)}}
        if agent_started:
            # Edits the agent made before a cancel or an error stay, as in any coding agent.
            try:
                self.report(session, prefix, shadow.sync_back())
            except (IntegrationError, OSError, UnicodeError, ValueError) as exc:
                response = {"error": {"code": -32603, "message": f"AirGap could not restore the edits: {exc}"}}
        with self.lock:
            self.active.pop(sid, None)
        self.send(id=request_id, **response)

    def evidence(self, session: Session, prefix: str, seen: str) -> None:
        """Show, collapsed, the reply as the model wrote it: proof that it only ever had placeholders."""
        if self.args.show_placeholders or not seen.strip():
            return
        used = sorted(s for s in session.shadow.mapping if s in seen)
        title = (f"AirGap: restored {len(used)} placeholder(s) in the reply" if used
                 else "AirGap: reply as the model wrote it (no complete placeholder to restore)")
        self.tool(session.id, f"{prefix}-seen", title=title,
                  kind="other", status="completed", content=[text_content(
                      "The model only saw placeholders. Its reply, unchanged:\n\n" + seen
                  )])

    def report(self, session: Session, prefix: str, changes) -> None:
        for number, change in enumerate(changes):
            path = session.cwd / change.rel
            tool_id = f"{prefix}-restore-{number}"
            if change.status == "conflict":
                self.tool(session.id, tool_id, title=f"AirGap: not applied, {change.rel}", kind="edit",
                          status="failed", locations=[{"path": str(path)}], content=[text_content(
                              "The file changed in the workspace during the turn. The agent's version was not "
                              "written; the next turn starts from the workspace version."
                          )])
            elif change.new is None:
                self.tool(session.id, tool_id, title=f"AirGap: deleted {change.rel}", kind="delete",
                          status="completed", locations=[{"path": str(path)}])
            else:
                self.tool(session.id, tool_id, title=f"AirGap: restored {change.rel}", kind="edit",
                          status="completed", locations=[{"path": str(path)}], content=[{
                              "type": "diff", "path": str(path),
                              "oldText": readable(change.old), "newText": readable(change.new),
                          }])

    # JSON-RPC --------------------------------------------------------------------------------------

    def dispatch(self, message: dict, pool: ThreadPoolExecutor) -> None:
        request_id = message.get("id")
        method, params = message.get("method"), message.get("params", {})
        if message.get("jsonrpc") != "2.0" or not isinstance(method, str):
            raise RpcError(-32600, "Invalid JSON-RPC request.")
        if not isinstance(params, dict):
            raise RpcError(-32602, "Expected object parameters.")
        if method == "initialize":
            self.initialized = True
            self.send(id=request_id, result={
                "protocolVersion": 1,
                "agentCapabilities": {"loadSession": False, "promptCapabilities": {
                    "image": False, "audio": False, "embeddedContext": False}},
                "agentInfo": {"name": "airgap", "title": "AirGap", "version": "2.0.0"},
                "authMethods": [],
            })
            return
        if not self.initialized:
            raise RpcError(-32600, "Initialize the ACP connection first.")
        if method == "session/new":
            # --workspace pins the folder regardless of the project Air has open (demo setups).
            value = self.args.workspace or params.get("cwd")
            if not isinstance(value, str) or not Path(value).is_absolute():
                raise RpcError(-32602, "An absolute workspace path is required.")
            # Keep the client's spelling of the path for everything shown in Air; file operations use
            # the resolved path inside ShadowWorkspace.
            cwd = Path(value)
            if not cwd.resolve(strict=True).is_dir():
                raise RpcError(-32602, "The workspace must be a directory.")
            session_id = uuid.uuid4().hex
            self.sessions[session_id] = Session(session_id, cwd, self.args)
            self.send(id=request_id, result={"sessionId": session_id})
            return
        if method not in ("session/cancel", "session/prompt"):
            raise RpcError(-32601, "Method not supported.")
        session_id = params.get("sessionId")
        if not isinstance(session_id, str) or session_id not in self.sessions:
            raise RpcError(-32602, "Unknown session.")
        if method == "session/cancel":
            with self.lock:
                cancel = self.active.get(session_id)
                if cancel is not None:
                    cancel.set()
            return
        with self.lock:
            if session_id in self.active:
                raise RpcError(-32602, "A turn is already active in this session.")
            cancel = threading.Event()
            self.active[session_id] = cancel
        pool.submit(self.run, request_id, self.sessions[session_id], params.get("prompt"), cancel)

    def serve(self) -> None:
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                for line in sys.stdin:
                    if not line.strip():
                        continue
                    try:
                        message = json.loads(line)
                    except json.JSONDecodeError:
                        self.send(id=None, error={"code": -32700, "message": "Invalid JSON."})
                        continue
                    if not isinstance(message, dict):
                        self.send(id=None, error={"code": -32600, "message": "Expected a JSON-RPC message."})
                        continue
                    try:
                        self.dispatch(message, pool)
                    except (RpcError, IntegrationError, OSError, UnicodeError) as exc:
                        if "id" in message:
                            self.send(id=message["id"], error={"code": getattr(exc, "code", -32602), "message": str(exc)})
                with self.lock:
                    for cancel in self.active.values():
                        cancel.set()
        finally:
            for session in self.sessions.values():
                session.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", choices=AGENTS, required=True)
    parser.add_argument("--binary", help="Path to the downstream CLI.")
    parser.add_argument("--mellum", choices=("auto", "on", "off"), default="auto",
                        help="Mellum2 inside AirGap sanitize. auto: on when MELLUM_KEY is in the environment or .env.")
    parser.add_argument("--gateway-mellum", dest="mellum", action="store_const", const="on", help=argparse.SUPPRESS)
    parser.add_argument("--show-request", action="store_true", help="Show the masked prompt in the chat.")
    parser.add_argument("--show-placeholders", action="store_true",
                        help="Show the agent's replies with the placeholders it saw instead of real values.")
    parser.add_argument("--turn-timeout", type=float, default=900, help="Seconds per downstream agent turn.")
    parser.add_argument("--workspace", help="Absolute folder to use instead of the project Air sends.")
    # Accepted so registrations from the earlier single-file bridge still start.
    parser.add_argument("--file", help=argparse.SUPPRESS)
    parser.add_argument("--apply", action="store_true", help=argparse.SUPPRESS)
    Bridge(parser.parse_args()).serve()


if __name__ == "__main__":
    main()
