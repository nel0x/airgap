# AirGap jury demo

Run these commands from the repository root with Python 3.12 or newer. The demo uses the AirGap gateway in `gateway/` and this directory’s synthetic fixture.

## Rehearse offline

```bash
python3 -B demo/run.py
```

Add `--step` to pause between stages. The mock agent applies the known retry edit. The gateway still runs its real sanitize and restore commands.

## Present with Claude Code

Use an authenticated Claude Code CLI that supports `--restricted` (v2.1.248 or newer).

```bash
python3 -B demo/run.py --step --agent claude --show-request
```

The terminal shows the exact prompt supplied to Claude Code on stdin, including the task and the masked file. Claude Code runs in the masked directory with built-in tools disabled and proposes a one-line patch. The demo validates and applies the patch locally, then AirGap restores the original values. This display shows the prompt crossing the local handoff. Claude Code can wrap it in its own Messages API request.

To save just the prompt, add `--request-out demo-request.txt` with a new filename. To rehearse the same view offline, use `--agent mock --show-request`. To also enable Mellum2 classification during sanitize, add `--gateway-mellum` with `MELLUM_KEY` already exported.

## Present with Mellum2 as the editor

With `MELLUM_KEY` already exported in your shell, run:

```bash
python3 -B demo/run.py --step --gateway-mellum --agent mellum
```

This enables Mellum2 in two places. During sanitize, AirGap can use the model for the ambiguous `vendor_blob` candidate. Look for the gateway’s `hard`, `clusters` and `verdicts` counters. During editing, a separate call receives only the masked file and proposes a one-line change. The demo validates and applies that edit. The stage pauses let you explain what the audience is seeing.

For a live editing demo with local gateway classification, omit `--gateway-mellum`. For a completely offline rehearsal, omit both Mellum flags.

## What to show

1. Point to the two password fragments and the release hash in the original fixture.
2. Show the sanitized file the agent gets. Both fragments are masked, the hash matches, and the assignment is still valid Python.
3. Ask the agent to increase `retries` from `2` to `3`.
4. Show the final diff. The script checks that the original values were restored byte-for-byte apart from that one edit.

The temporary workspace exists for the duration of the command and is cleaned up afterward. The agent request contains the masked `config.py` and the task. The original fixture and restoration mapping stay outside that request.
