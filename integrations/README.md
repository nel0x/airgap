# AirGap agent integrations

## Quick start: AirGap in JetBrains Air

Needs [JetBrains Air](https://air.dev), Python 3.12+ and [Claude Code](https://claude.com/claude-code) (`claude auth login`).

```bash
cp .env.example .env                              # optional: MELLUM_KEY=... lets Mellum2 judge
python3 -B integrations/air_config.py --install   # registers "AirGap (Claude Code)" in ~/.jetbrains/acp.json
```

Restart Air (Cmd+Q), open your project, start a chat with **AirGap (Claude Code)**, not Air's own Claude Code.
The first step must be *AirGap: mask workspace*; the agent sees placeholders, you and your files keep real values.
Run `--install` again after moving the repo. `--demo` uses the fake-secret workspace `demo/live` instead.

## Overview

For the separate local model API transport and current coverage, see [AirGap model proxy](proxy/README.md).

These adapters live outside the scoring image. They call the same `gateway/gateway.py sanitize` and `restore` commands as the challenge. During sanitize, the selected UTF-8 source file and the user prompt share a temporary workspace. The downstream agent receives the masked prompt and file, proposes one contiguous edit, and AirGap restores the edited file and the agent's summary locally. These command-line runners are intended for a one-file jury demo; the JetBrains Air agent below covers the whole workspace.

## Claude Code and Codex

Use an authenticated CLI on your PATH. Claude Code must support `--restricted` (2.1.248+). Use Python 3.12 or newer. From the repo root:

```bash
python3 -B integrations/run.py --agent claude --show-request
python3 -B integrations/run.py --agent codex --show-request
```

These commands use the synthetic fixture and show the restored diff as a preview. For another workspace, pass `--workspace <dir> --file <relative-path> --prompt '<task>'`. Add `--apply` to write the edit to that workspace. `--show-request` prints the exact masked text passed to the CLI on stdin. The provider's API envelope is assembled by the CLI. The offline rehearsal uses `--agent mock`.

## JetBrains Air (ACP): the whole workspace behind AirGap

`air_acp.py` is an ACP v1 agent (JSON-RPC over stdio). You chat in Air as usual; behind it Claude Code
works on a **masked shadow copy of the whole workspace** and never sees the real files:

1. **First prompt of a session:** AirGap runs `gateway.py sanitize` over the workspace into a private
   temporary folder. Air shows this as the tool call *AirGap: mask workspace* with file and value counts.
   Left out of the copy: binary files, symlinks, `.git` and other VCS data, dependency and cache folders,
   editor and agent settings (`.idea`, `.vscode`, `.claude`, ...).
2. **Every turn:** your prompt is masked with the same surrogates. Claude Code runs headless with
   `--restricted` in the shadow folder: only `Read, Edit, Write, Glob, Grep`, no shell, no web fetch, no
   MCP servers, no user or project settings, file tools confined to the shadow folder. Its tool calls appear
   live in Air with the real paths. The conversation continues across turns (`--resume`).
3. **After every turn:** AirGap restores the files the agent changed (`gateway.py restore`), writes them
   into the real workspace and shows each one as a diff. A file you changed yourself during the turn is
   not overwritten; Air marks it as *not applied*. Files you change between turns are masked again before
   the next turn, with the surrogates the agent already knows.

Setup: see the quick start at the top. `--install` writes these entries into `~/.jetbrains/acp.json`;
without it, `python3 -B integrations/air_config.py` only prints them for a manual merge (or for Air's agent
selector → *Add ACP Agent*). For a rehearsal without network, pick **AirGap (offline rehearsal)**.

Options (for `air_config.py`; the same flags exist on `air_acp.py`):

- By default the agent works on the project Air has open. `--workspace DIR` pins another folder,
  `--demo` pins `demo/live`.
- `--show-request` / `--no-show-request` shows the masked prompt in the chat (on with `--install`).
- By default AirGap maps the agent's replies back, so you read real values; files are always written with
  real values. A collapsed step *AirGap: restored N placeholder(s) in the reply* then holds the reply exactly
  as the model wrote it, as proof that it only had placeholders. `--show-placeholders` shows the replies with
  the surrogates instead (off by default).
- `--mellum auto|on|off` controls Mellum2 inside AirGap. `auto` (default) turns it on whenever `MELLUM_KEY`
  is in Air's environment or in the repo's git-ignored `.env`, from the next chat on, without reinstalling.
  The key goes only into the gateway's process; Claude Code never receives it or any other `MELLUM_*`
  variable. Claude Code uses its own login.

Limits: Codex is not offered in this mode, because its file access goes through a shell that can read
outside the shadow folder. The agent cannot run commands or tests. Text files over 1 MB are left out of
the copy. Values the detector does not recognise stay visible in the copy; values it recognised once
are replaced everywhere, including in later edits and prompts.

```bash
python3 -B -m unittest integrations.test_air_acp -v
```

The tests drive the agent over stdio like Air, with the offline agent and with a stand-in `claude` binary
that records its arguments, working folder, prompt and every file it can read. For ACP registration in
Air, see [JetBrains Air](https://www.jetbrains.com/help/air/air-in-ides-manage-agents.html).

## Optional native prompt hooks

```bash
python3 -B integrations/hooks.py config
```

Merge the printed `hooks.UserPromptSubmit` entry into the Claude Code settings or Codex `.codex/hooks.json` for the workspace where you want the guard. Codex may require you to review and trust the hook through its normal workflow. The hook checks the prompt offline and blocks when AirGap changes it. This is a prompt guard. The separate runners above provide the masked file handoff and restore.

- [Claude Code hooks](https://code.claude.com/docs/en/hooks)
- [Codex hooks](https://learn.chatgpt.com/docs/hooks)
