"""Run the downstream coding agent inside the masked shadow workspace and stream what it does.

Claude Code runs headless in ``--restricted`` mode: no command-running tools, no web fetch, no user or
project settings, no MCP servers, and its file tools are confined to the shadow directory. It keeps its
conversation across ACP turns with ``--session-id`` / ``--resume``; the stored transcript holds only
masked text.

Codex is not offered here: its file access goes through a shell, which can read outside the shadow copy.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import subprocess
import threading
import time
import uuid

from runtime import Cancelled, IntegrationError


AGENTS = ("claude", "mock")
CLAUDE_TOOLS = "Read,Edit,Write,Glob,Grep"
TOOL_KINDS = {"Read": "read", "Edit": "edit", "Write": "edit", "Glob": "search", "Grep": "search"}
SYSTEM = (
    "You work in a masked copy of the user's project. AirGap replaced credentials, hosts and personal "
    "data with realistic placeholder values of the same shape. Keep those values unchanged unless the "
    "task is about them; AirGap maps them back to the real values when your edits are applied. When "
    "you quote such a value, always write it in full, character for character: never shorten, redact or "
    "elide it (no '...'), because AirGap can only map back complete values. You cannot run commands. "
    "Edit files directly and finish with a short summary of what you changed."
)


@dataclass
class Event:
    kind: str              # "text", "tool", "tool_done"
    text: str = ""
    id: str = ""
    name: str = ""
    input: dict = field(default_factory=dict)
    error: bool = False


def stream_lines(argv: list[str], *, cwd: Path, env: dict[str, str], data: str, timeout: float,
                 cancel: threading.Event | None) -> Iterator[str]:
    try:
        process = subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", errors="replace",
        )
    except FileNotFoundError as exc:
        raise IntegrationError(f"Executable not found: {Path(argv[0]).name}.") from exc
    stopped: list[str] = []

    def drain() -> None:
        process.stderr.read()

    def watch() -> None:
        end = time.monotonic() + timeout
        while process.poll() is None:
            if cancel is not None and cancel.is_set():
                stopped.append("cancel")
            elif time.monotonic() > end:
                stopped.append("timeout")
            if stopped:
                process.kill()
                return
            time.sleep(0.1)

    threading.Thread(target=drain, daemon=True).start()
    threading.Thread(target=watch, daemon=True).start()
    try:
        try:
            process.stdin.write(data)
            process.stdin.close()
        except BrokenPipeError:
            pass
        for line in process.stdout:
            yield line
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
    if "cancel" in stopped:
        raise Cancelled("The turn was cancelled.")
    if stopped:
        raise IntegrationError(f"{Path(argv[0]).name} did not finish within {int(timeout)} s.")
    if process.returncode:
        raise IntegrationError(
            f"{Path(argv[0]).name} exited with code {process.returncode}. Check its version and login."
        )


class ClaudeAgent:
    def __init__(self, binary: str | None = None, timeout: float = 900) -> None:
        self.binary = binary or "claude"
        self.timeout = timeout
        self.session_id = str(uuid.uuid4())
        self.resumable = False

    def turn(self, shadow: Path, prompt: str, cancel: threading.Event | None = None) -> Iterator[Event]:
        argv = [
            self.binary, "--print", "--restricted", "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
            "--disable-slash-commands", "--tools", CLAUDE_TOOLS, "--permission-mode", "acceptEdits",
            "--output-format", "stream-json", "--verbose", "--append-system-prompt", SYSTEM,
        ]
        argv += ["--resume", self.session_id] if self.resumable else ["--session-id", self.session_id]
        env = {name: value for name, value in os.environ.items()
               if not name.startswith(("MELLUM_", "GATEWAY_", "AIRGAP_"))}
        finished = False
        for line in stream_lines(argv, cwd=shadow, env=env, data=prompt, timeout=self.timeout, cancel=cancel):
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(message, dict):
                continue
            kind = message.get("type")
            body = message.get("message") if kind in ("assistant", "user") else None
            content = body.get("content") if isinstance(body, dict) else None
            if kind == "assistant" and isinstance(content, list):
                for block in content:
                    if not isinstance(block, dict):
                        continue
                    if block.get("type") == "text" and isinstance(block.get("text"), str):
                        yield Event("text", text=block["text"])
                    elif block.get("type") == "tool_use":
                        tool_input = block.get("input")
                        yield Event("tool", id=str(block.get("id", "")), name=str(block.get("name", "")),
                                    input=tool_input if isinstance(tool_input, dict) else {})
            elif kind == "user" and isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "tool_result":
                        yield Event("tool_done", id=str(block.get("tool_use_id", "")),
                                    error=bool(block.get("is_error")))
            elif kind == "result":
                finished = True
                self.resumable = True
                if message.get("is_error"):
                    raise IntegrationError("Claude Code reported an error for this turn.")
        if not finished:
            raise IntegrationError("Claude Code ended without a result.")


class MockAgent:
    """Offline rehearsal: finds `retries = 2` in the shadow copy and raises it to 3."""

    def turn(self, shadow: Path, prompt: str, cancel: threading.Event | None = None) -> Iterator[Event]:
        for path in sorted(p for p in shadow.rglob("*") if p.is_file()):
            text = path.read_text(encoding="utf-8", errors="surrogateescape")
            if "retries = 2" in text:
                yield Event("tool", id="mock-read", name="Read", input={"file_path": str(path)})
                yield Event("tool_done", id="mock-read")
                path.write_text(text.replace("retries = 2", "retries = 3", 1),
                                encoding="utf-8", errors="surrogateescape")
                yield Event("tool", id="mock-edit", name="Edit", input={"file_path": str(path)})
                yield Event("tool_done", id="mock-edit")
                first = text.splitlines()[0] if text else ""
                yield Event("text", text=f"Raised the retry limit to 3 in {path}. The file starts with `{first}`.")
                return
        yield Event("text", text="The offline rehearsal agent found no retry setting to change.")


def make_agent(name: str, binary: str | None = None, timeout: float = 900):
    if name == "claude":
        return ClaudeAgent(binary, timeout)
    if name == "mock":
        return MockAgent()
    raise IntegrationError(f"Unsupported downstream agent: {name}.")
