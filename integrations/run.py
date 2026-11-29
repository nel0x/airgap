"""Use a Claude Code or Codex turn behind the AirGap gateway."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from agents import AGENTS, run_agent
from runtime import DEFAULT_TASK, FIXTURE, IntegrationError, run_turn


def show_prompt(request: str) -> None:
    print(f"--- exact masked agent input ---\n{request}\n--- end of input ---", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", choices=AGENTS, required=True)
    parser.add_argument("--binary", help="Path to the downstream CLI.")
    parser.add_argument("--workspace", type=Path, default=FIXTURE)
    parser.add_argument("--file", default="config.py", help="One UTF-8 file relative to the workspace.")
    parser.add_argument("--prompt", default=DEFAULT_TASK)
    parser.add_argument("--apply", action="store_true", help="Apply the restored edit to the selected file.")
    parser.add_argument("--show-request", action="store_true", help="Print the exact masked agent input.")
    parser.add_argument("--gateway-mellum", action="store_true", help="Enable Mellum2 inside AirGap sanitize.")
    args = parser.parse_args()
    try:
        turn = run_turn(
            workspace=args.workspace, filename=args.file, prompt=args.prompt, apply=args.apply,
            mellum=args.gateway_mellum, show_request=show_prompt if args.show_request else None,
            agent=lambda request, shadow: run_agent(args.agent, request, shadow, binary=args.binary),
        )
    except (IntegrationError, OSError, UnicodeError) as exc:
        print(f"AirGap: {exc}", file=sys.stderr)
        return 1
    print(turn.summary)
    if turn.diff:
        print("Applied restored edit." if turn.applied else "Restored diff (preview).")
        print(turn.diff, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
