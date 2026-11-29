"""Optional UserPromptSubmit guard shared by Claude Code and Codex."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shlex
import sys
import tempfile

from runtime import IntegrationError, gateway


def guard() -> int:
    try:
        event = json.load(sys.stdin)
        prompt = event.get("prompt") if isinstance(event, dict) else None
        if not isinstance(prompt, str):
            raise IntegrationError("The hook did not receive a text prompt.")
        with tempfile.TemporaryDirectory(prefix="airgap-hook-") as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            clear = prompt.encode()
            (source / "prompt.md").write_bytes(clear)
            masked = root / "masked"
            gateway("sanitize", source, masked, root / "mapping.json")
            if (masked / "prompt.md").read_bytes() == clear:
                return 0
        print("AirGap detected sensitive text. Send this prompt through the AirGap integration.", file=sys.stderr)
    except (IntegrationError, OSError, UnicodeError, ValueError):
        print("AirGap could not check the prompt. Use the protected runner.", file=sys.stderr)
    return 2


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("guard", "config"))
    args = parser.parse_args()
    if args.action == "guard":
        return guard()
    cmd = shlex.join([sys.executable, "-B", str(Path(__file__).resolve()), "guard"])
    print(json.dumps({"hooks": {"UserPromptSubmit": [{"hooks": [
        {"type": "command", "command": cmd, "timeout": 35},
    ]}]}}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
