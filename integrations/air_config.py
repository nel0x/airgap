"""Register the AirGap agents with JetBrains Air.

    python3 -B integrations/air_config.py --install

writes the entries into ~/.jetbrains/acp.json (other agents stay, the old file is kept as a backup),
checks the Claude Code login and prints the next steps. The agent works on the project Air has open;
--demo pins the demo workspace demo/live instead (created from demo/fixture if it is missing). Without --install the entries are only printed, to merge by hand.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from downstream import AGENTS
from runtime import FIXTURE, ROOT, mellum_settings

CONFIG = Path.home() / ".jetbrains" / "acp.json"
DEMO_WORKSPACE = ROOT / "demo" / "live"
LABELS = {"claude": "Claude Code", "mock": "offline rehearsal"}


def entries(args: argparse.Namespace, agents, workspace: Path | None) -> dict:
    servers = {}
    for name in agents:
        launch = ["-B", str(Path(__file__).with_name("air_acp.py").resolve()), "--agent", name]
        if name != "mock":
            launch += ["--binary", shutil.which(name)]
        if args.show_request:
            launch.append("--show-request")
        if args.show_placeholders:
            launch.append("--show-placeholders")
        if args.mellum != "auto":
            launch += ["--mellum", args.mellum]
        if workspace is not None:
            launch += ["--workspace", str(workspace.resolve())]
        servers[f"AirGap ({LABELS[name]})"] = {
            "command": sys.executable, "args": launch, "use_idea_mcp": False, "use_custom_mcp": False,
        }
    return servers


def claude_login(binary: str) -> bool | None:
    try:
        result = subprocess.run([binary, "auth", "status"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.returncode == 0


def install(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    if sys.version_info < (3, 12):
        parser.error("Run the installer with Python 3.12 or newer; Air will use the same interpreter.")
    agents = list(args.agent or AGENTS)
    notes = []
    if "claude" in agents and shutil.which("claude") is None:
        if args.agent:
            parser.error("Claude Code is not on your PATH. Install it from https://claude.com/claude-code")
        agents.remove("claude")
        notes.append("Claude Code was not found, so only the offline rehearsal agent was registered. "
                     "Install Claude Code and run this command again.")
    # Default: the project folder Air has open. --demo pins the demo workspace, --workspace any folder.
    workspace = args.workspace or (DEMO_WORKSPACE if args.demo else None)
    if workspace is not None:
        workspace = workspace.expanduser()
        if not workspace.is_dir():
            if workspace.resolve() != DEMO_WORKSPACE.resolve():
                parser.error(f"Not a folder: {workspace}")
            workspace.mkdir(parents=True)
            shutil.copy(FIXTURE / "config.py", workspace / "config.py")
            notes.append(f"Created the demo workspace {workspace.relative_to(ROOT)} from demo/fixture "
                         "(git-ignored; reset it with: cp demo/fixture/config.py demo/live/).")

    config = args.config.expanduser()
    current = {}
    if config.exists():
        try:
            current = json.loads(config.read_text(encoding="utf-8") or "{}")
        except json.JSONDecodeError:
            parser.error(f"{config} is not valid JSON. Fix or move it, then run this again.")
        if not isinstance(current, dict) or not isinstance(current.get("agent_servers", {}), dict):
            parser.error(f"{config} does not have the expected agent_servers object.")
        shutil.copy2(config, config.with_name(config.name + ".airgap-backup"))
    servers = entries(args, agents, workspace)
    current.setdefault("agent_servers", {}).update(servers)
    config.parent.mkdir(parents=True, exist_ok=True)
    staged = config.with_name(config.name + ".airgap-tmp")
    staged.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
    os.replace(staged, config)

    print(f"Registered in {config}: {', '.join(servers)}")
    if config.with_name(config.name + ".airgap-backup").exists():
        print(f"Previous file kept as {config.name}.airgap-backup")
    print(f"Workspace: {workspace if workspace else 'the project folder Air has open'}")
    if "claude" in agents:
        login = claude_login(shutil.which("claude"))
        print("Claude Code: " + {True: "logged in", False: "NOT logged in, run: claude auth login",
                                 None: "login state unknown, check with: claude auth status"}[login])
    if args.mellum == "off":
        print("Mellum2 inside AirGap: off")
    elif "MELLUM_KEY" in mellum_settings():
        print("Mellum2 inside AirGap: on (key found; it is passed to the gateway only)")
    else:
        print("Mellum2 inside AirGap: off for now. Put MELLUM_KEY=... into the repo's .env to turn it on; "
              "it applies from the next Air chat, no reinstall needed.")
    for note in notes:
        print("Note: " + note)
    try_it = ("Increase the retry limit from 2 to 3 in config.py and tell me the exact value of vendor_blob."
              if workspace is not None and workspace.resolve() == DEMO_WORKSPACE.resolve()
              else "any task on your project.")
    print("\nNext steps:\n"
          "  1. Quit Air completely (Cmd+Q) and start it again.\n"
          "  2. Open your project, start a new chat and pick 'AirGap (Claude Code)' (not Air's own 'Claude Code').\n"
          f"  3. Ask: {try_it}\n"
          "     The first step in the chat must be 'AirGap: mask workspace'.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--install", action="store_true", help="Write the entries into the Air config.")
    parser.add_argument("--config", type=Path, default=CONFIG, help="Air ACP config file (default: %(default)s).")
    parser.add_argument("--agent", choices=AGENTS, action="append",
                        help="Downstream agent; repeat for several entries. Default: claude and mock.")
    parser.add_argument("--show-request", action=argparse.BooleanOptionalAction, default=None,
                        help="Show the masked prompt in the chat (default: on with --install).")
    parser.add_argument("--show-placeholders", action=argparse.BooleanOptionalAction, default=None,
                        help="Show replies with the placeholders the agent saw instead of real values (default: off).")
    parser.add_argument("--mellum", choices=("auto", "on", "off"), default="auto",
                        help="Mellum2 inside AirGap. auto (default): on whenever MELLUM_KEY is in the "
                             "environment or the repo's .env.")
    parser.add_argument("--gateway-mellum", dest="mellum", action="store_const", const="on", help=argparse.SUPPRESS)
    parser.add_argument("--workspace", type=Path,
                        help="Folder the agent works on instead of the project Air has open.")
    parser.add_argument("--demo", action="store_true",
                        help="Pin the demo workspace demo/live (created from demo/fixture) instead of the open project.")
    parser.add_argument("--no-pin", action="store_true", help=argparse.SUPPRESS)  # the default now; kept for old commands
    args = parser.parse_args()
    if args.show_request is None:
        args.show_request = args.install
    if args.show_placeholders is None:
        args.show_placeholders = False  # the user reads real values; the model's own wording is shown collapsed
    if args.install:
        install(args, parser)
        return
    if args.workspace is not None and not args.workspace.is_dir():
        parser.error(f"Not a folder: {args.workspace}")
    agents = args.agent or AGENTS
    for name in agents:
        if name != "mock" and shutil.which(name) is None:
            parser.error(f"Install {LABELS[name]} or select an available --agent.")
    print(json.dumps({"agent_servers": entries(args, agents, args.workspace)}, indent=2))


if __name__ == "__main__":
    main()
