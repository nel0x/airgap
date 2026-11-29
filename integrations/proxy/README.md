# AirGap model proxy

This is the first local API transport for the existing AirGap gateway. It covers each supported model request, including text supplied as local tool results. It uses the scoring gateway's existing `sanitize` CLI to discover sensitive values. The proxy maintains stable aliases per route namespace and restores them in JSON and SSE model replies. It uses the Python standard library and runs separately from the demo and scoring image.

## Start

From the repository root:

```bash
python3 -B -m integrations.proxy.server --port 0 --status
```

With `--port 0`, the OS chooses an available loopback port. For a fixed port, use `--port 8766` or omit the option to use `8765`. Keep the server running in its own terminal. It prints a Claude Code base URL and a Codex base URL. Copy the whole URL for the client you want to use. The URLs contain a local access token, so keep them private. `--status` prints the provider and the number of placeholder occurrences just before forwarding the request.

To keep those URLs stable across restarts, use a fixed port and provide a random `AIRGAP_PROXY_TOKEN` of at least 24 URL-safe characters. Aliases and opaque reasoning receipts live in memory and reset on restart. Start a fresh agent conversation after a restart. For independent protected conversations use distinct namespaces in place of `work`.

By default the proxy restores real values in the whole reply, so the answer you read in the client contains `Fjord7` although the model only saw `AGP_...`. For a demo, add `--show-placeholders`: the reply text then keeps the placeholders the model actually saw, while tool calls (edits, commands) still get the real values. A quick check without the flag is to ask the agent to spell a masked value backwards: restoration only replaces exact placeholders, so a reversed real value would mean it leaked.

Local rules and default masking of undecided candidates are used by default. Enable optional Mellum2 classification inside AirGap with `--gateway-mellum` and an exported `MELLUM_KEY`. The client still provides its own provider credential.

## Claude Code

Set `ANTHROPIC_BASE_URL` to the printed Claude Code base URL in the shell that starts Claude:

```bash
ANTHROPIC_BASE_URL='http://127.0.0.1:<port>/<token>/anthropic/work' claude
```

Start a fresh conversation. The proxy implements `/v1/messages` and `/v1/messages/count_tokens` with JSON and SSE. It forwards Anthropic protocol headers and the client's authorization. See [Claude Code gateway protocol](https://code.claude.com/docs/en/llm-gateway-protocol).

## Codex

For a first trial, merge these entries into the relevant Codex configuration and export your OpenAI **API** key as `OPENAI_API_KEY`:

```toml
model_provider = "airgap"

[model_providers.airgap]
name = "AirGap"
base_url = "http://127.0.0.1:<port>/<token>/openai/work/v1"
wire_api = "responses"
env_key = "OPENAI_API_KEY"
requires_openai_auth = false
supports_websockets = false
```

Then start a fresh Codex conversation. This route targets the OpenAI Responses API and uses HTTP SSE. ChatGPT-login routing and native WebSocket support are separate integration work. See [Codex provider configuration](https://github.com/openai/codex/blob/main/codex-rs/model-provider-info/src/lib.rs).

## Current coverage and tests

- Text prompts, instructions, locally declared function tools and text tool results are supported. A code-like text block uses the gateway's source-oriented detection, including split literals.
- Fixed protocol words and tool data have separate handling. For example, a tool's declared name is a protocol identifier, while a `name` inside its arguments can be masked. Model budgets such as `max_tokens` and numeric schema constraints retain their protocol values. If AirGap detects a sensitive numeric value in application data, the proxy blocks the request to protect both the secret and the numeric type.
- SSE restoration handles aliases spanning multiple events and preserves JSON escaping in tool-call arguments. Opaque reasoning can be replayed if it first passed back through the same session. IDs referencing provider-side conversation state and encrypted context from other sessions are rejected.
- Attachments, remote provider tools, background turns and unsupported endpoints are blocked. This service governs routed provider calls. Direct network calls made by local tools require separate egress controls. Detection coverage is limited to what the AirGap engine can recognize.
- Clients configured for the proxy fail with an error if the gateway cannot safely build the outbound request. The proxy uses fixed upstream hosts and suppresses request paths and bodies in its logs.
- JetBrains Air does not use this proxy. It runs the workspace-wide ACP agent `integrations/air_acp.py`, which masks the whole workspace into a shadow copy per session (see [the integrations README](../README.md#jetbrains-air-acp-the-whole-workspace-behind-airgap)).

```bash
python3 -B -m unittest integrations.proxy.test_proxy -v
```

The tests run the real HTTP handler over local socket pairs, invoke the real gateway, and simulate both providers at the network transport boundary. They cover a secret appearing in a later tool result, alias reuse and isolation, SSE restoration, quoted JSON arguments, opaque reasoning and rejection paths. A live smoke test still requires the provider credentials and a network-enabled environment.
