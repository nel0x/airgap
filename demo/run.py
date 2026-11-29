"""Run the staged AirGap jury demo on a synthetic workspace."""

from __future__ import annotations

import argparse
import ast
import difflib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


DEMO = Path(__file__).resolve().parent
GATEWAY = DEMO.parent / "gateway"
FILE = "config.py"
TASK = "Increase the retry limit from 2 to 3 in config.py."
EDIT = {"old_line": "retries = 2", "new_line": "retries = 3"}
AGENTS = {"mock": "mock", "mellum": "Mellum2", "claude": "Claude Code"}


def stage(title: str, interactive: bool) -> None:
    if interactive:
        input("\nPress Enter to continue… ")
    print(f"\n=== {title} ===", flush=True)


def run_gateway(command: str, source: Path, output: Path, mapping: Path, *, mellum: bool = False) -> None:
    env = os.environ.copy()
    for name in ("GATEWAY_CACHE_DIR", "GATEWAY_DETECTOR", "GATEWAY_REPORT"):
        env.pop(name, None)
    if mellum:
        env["GATEWAY_BUDGET_S"] = "22"
    else:
        env.pop("MELLUM_KEY", None)
    env["GATEWAY_UNASKED"] = "mask"
    env["GATEWAY_LOG"] = "info"
    subprocess.run(
        [
            sys.executable, "-B", str(GATEWAY / "gateway.py"), command,
            "--in", str(source), "--out", str(output), "--map", str(mapping),
        ],
        env=env,
        check=True,
        timeout=30,
    )


def replace_line(source: str, before: str, after: str) -> str:
    lines = source.splitlines(keepends=True)
    matching = [i for i, line in enumerate(lines) if line.rstrip("\r\n") == before]
    if len(matching) != 1:
        raise RuntimeError("Expected one matching retry setting.")
    index = matching[0]
    lines[index] = after + lines[index][len(before):]
    return "".join(lines)


def verify_masked(original: str, masked: str) -> None:
    if any(fragment in masked for fragment in ("Fjord7", "Moos!")):
        raise RuntimeError("A password fragment is still visible in the workspace.")
    decoy_line = next(line for line in original.splitlines() if line.startswith("BUILD_SHA = "))
    if decoy_line not in masked.splitlines():
        raise RuntimeError("The release hash decoy changed unexpectedly.")
    ast.parse(masked, filename=FILE)


def edit_prompt(masked: str) -> str:
    return (
        f"{TASK}\n"
        'Return a JSON object with exactly "old_line" and "new_line", both strings. '
        "Preserve all other lines.\n\n"
        f"Contents of the masked {FILE}:\n{masked}"
    )


def parse_edit(reply: str, agent: str) -> dict[str, str]:
    reply = reply.strip()
    if reply.startswith("```") and reply.endswith("```"):
        reply = "\n".join(reply.splitlines()[1:-1])
    try:
        edit = json.loads(reply)
    except json.JSONDecodeError:
        raise RuntimeError(f"{agent} did not return the requested edit.") from None
    if edit != EDIT:
        raise RuntimeError(f"{agent} proposed an edit outside the demo task.")
    return edit


def mellum_edit(prompt: str) -> dict[str, str]:
    sys.path.insert(0, str(GATEWAY))
    from airgap.mellum import Client
    from airgap.util import Deadline

    deadline = Deadline()
    deadline.mellum_end = deadline.finalize_at = time.monotonic() + 25
    client = Client(deadline)
    client.max_timeout = 22
    return parse_edit(client.complete(prompt, max_tokens=1400) or "", "Mellum2")


def claude_edit(prompt: str, workspace: Path) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("MELLUM_KEY", None)
    completed = subprocess.run(
        [
            "claude", "--print", "--restricted", "--tools", "",
            "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
            "--disable-slash-commands", "--no-session-persistence", "--output-format", "json",
            "--system-prompt", "Propose a single line replacement using the supplied Python source.",
        ],
        cwd=workspace,
        input=prompt,
        encoding="utf-8",
        capture_output=True,
        env=env,
        timeout=40,
    )
    if completed.returncode:
        raise RuntimeError(f"Claude Code exited with code {completed.returncode}. Check its version and login.")
    try:
        response = json.loads(completed.stdout)
    except json.JSONDecodeError:
        raise RuntimeError("Claude Code did not return a JSON result.") from None
    if not isinstance(response, dict) or response.get("is_error") or not isinstance(response.get("result"), str):
        raise RuntimeError("Claude Code did not complete the editing task.")
    return parse_edit(response["result"], "Claude Code")


def run_demo(args: argparse.Namespace) -> None:
    with tempfile.TemporaryDirectory(prefix="airgap-demo-") as tmp:
        run_dir = Path(tmp)
        original_dir = run_dir / "original"
        masked_dir = run_dir / "masked"
        restored_dir = run_dir / "restored"
        mapping = run_dir / "mapping.json"
        original_dir.mkdir()
        original_bytes = (DEMO / "fixture" / FILE).read_bytes()
        original_path = original_dir / FILE
        original_path.write_bytes(original_bytes)
        original = original_bytes.decode("utf-8")

        stage("1. Original fixture (synthetic values)", interactive=False)
        print(original, end="", flush=True)

        stage("2. AirGap sanitizes the agent workspace", args.step)
        run_gateway("sanitize", original_dir, masked_dir, mapping, mellum=args.gateway_mellum)
        agent_file = masked_dir / FILE
        masked = agent_file.read_bytes().decode("utf-8")
        verify_masked(original, masked)
        print(f"Agent file: {agent_file}")
        print(masked, end="", flush=True)
        print("Both password fragments hidden. Release hash preserved.", flush=True)

        agent = AGENTS[args.agent]
        stage(f"3. Coding agent ({agent})", args.step)
        prompt = edit_prompt(masked)
        if args.show_request:
            label = {
                "claude": "Live handoff to Claude Code (exact stdin)",
                "mellum": "User message sent to Mellum2",
                "mock": "Offline preview (no request sent)",
            }[args.agent]
            print(f"--- {label} ---\n{prompt}--- end of prompt ---", flush=True)
        else:
            print(TASK, flush=True)
        if args.request_out is not None:
            with args.request_out.open("xb") as trace:
                trace.write(prompt.encode("utf-8"))
        if args.agent == "claude":
            edit = claude_edit(prompt, masked_dir)
        elif args.agent == "mellum":
            edit = mellum_edit(prompt)
        else:
            edit = EDIT
        edited = replace_line(masked, edit["old_line"], edit["new_line"])
        agent_file.write_bytes(edited.encode("utf-8"))
        print(f"{agent} edit applied to masked workspace: {edit['old_line']} -> {edit['new_line']}", flush=True)

        stage("4. Restore and inspect the final diff", args.step)
        run_gateway("restore", masked_dir, restored_dir, mapping)
        final = (restored_dir / FILE).read_bytes()
        expected = replace_line(original, EDIT["old_line"], EDIT["new_line"]).encode("utf-8")
        if final != expected or original_path.read_bytes() != original_bytes:
            raise RuntimeError("The restored file differs from the expected one-line change.")
        diff = difflib.unified_diff(
            original.splitlines(keepends=True),
            final.decode("utf-8").splitlines(keepends=True),
            fromfile=f"original/{FILE}",
            tofile=f"restored/{FILE}",
        )
        print("".join(diff), end="")
        print("Verified: the retry setting is the only change.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", choices=AGENTS, default="mock")
    parser.add_argument("--gateway-mellum", action="store_true", help="Enable Mellum2 during sanitize.")
    parser.add_argument("--step", action="store_true", help="Pause between stages for presenting.")
    parser.add_argument("--show-request", action="store_true", help="Show the exact agent prompt.")
    parser.add_argument("--request-out", type=Path, help="Save only the agent prompt to a new file.")
    args = parser.parse_args()
    if (args.agent == "mellum" or args.gateway_mellum) and not os.environ.get("MELLUM_KEY", "").strip():
        parser.error("Export MELLUM_KEY before enabling Mellum2.")
    if args.step and not sys.stdin.isatty():
        parser.error("--step requires an interactive terminal.")
    if args.agent == "claude" and shutil.which("claude") is None:
        parser.error("Claude Code must be installed and available as claude.")
    os.environ.pop("GATEWAY_CACHE_DIR", None)
    try:
        run_demo(args)
    except (RuntimeError, OSError, SyntaxError, subprocess.SubprocessError) as exc:
        print(f"Demo stopped: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
