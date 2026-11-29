"""Launch the downstream agent with the sanitized request."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading

from runtime import IntegrationError, command


AGENTS = ("claude", "codex", "mock")


def run_agent(agent: str, request: str, shadow: Path, *, binary: str | None = None,
              cancel: threading.Event | None = None) -> str:
    if agent == "mock":
        edit = "retries = 2" in request
        return json.dumps({
            "summary": "Updated the retry setting." if edit else "No retry change was needed.",
            "old": "retries = 2" if edit else "",
            "new": "retries = 3" if edit else "",
        })

    env = os.environ.copy()
    env.pop("MELLUM_KEY", None)
    executable = binary or agent
    if agent == "claude":
        reply = command(
            [executable, "--print", "--restricted", "--tools", "", "--strict-mcp-config",
             "--mcp-config", '{"mcpServers":{}}', "--disable-slash-commands",
             "--no-session-persistence", "--output-format", "json",
             "--system-prompt", "Propose one exact edit to the supplied masked source."],
            cwd=shadow, env=env, timeout=55, data=request, cancel=cancel,
        )
        if reply.returncode:
            raise IntegrationError(f"Claude Code exited with code {reply.returncode}. Check its version and login.")
        try:
            result = json.loads(reply.stdout)
        except json.JSONDecodeError as exc:
            raise IntegrationError("Claude Code did not return a JSON result.") from exc
        if not isinstance(result, dict) or result.get("is_error") or not isinstance(result.get("result"), str):
            raise IntegrationError("Claude Code did not complete the editing task.")
        return result["result"]

    with tempfile.TemporaryDirectory(prefix="airgap-codex-response-") as tmp:
        final = Path(tmp) / "last-message.txt"
        reply = command(
            [executable, "exec", "--cd", str(shadow), "--skip-git-repo-check", "--ephemeral",
             "--ignore-user-config", "--sandbox", "read-only",
             "--disable", "shell_tool", "--disable", "unified_exec", "--disable", "apps",
             "--disable", "plugins", "--disable", "multi_agent", "-c", 'web_search="disabled"',
             "--output-last-message", str(final), "-"],
            cwd=shadow, env=env, timeout=65, data=request, cancel=cancel,
        )
        if reply.returncode or not final.is_file():
            raise IntegrationError(f"Codex did not complete the editing task (exit {reply.returncode}). Check its login.")
        return final.read_text(encoding="utf-8")
