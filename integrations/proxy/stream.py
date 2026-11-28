"""Decode local aliases in JSON messages and SSE text or tool-argument deltas."""

from __future__ import annotations

import json

from integrations.runtime import IntegrationError
from .redaction import replacements


MAX_EVENT = 2_000_000
OPENAI_LANES = {
    "response.output_text": False,
    "response.refusal": False,
    "response.function_call_arguments": True,
    "response.reasoning_summary_text": False,
}
ANTHROPIC_LANES = {"text_delta": ("text", False), "input_json_delta": ("partial_json", True)}


class Restore:
    """Put raw values back into a model reply.

    With ``text=False`` only tool calls are restored (so edits and commands still use the real
    values) and the reply text the user reads keeps the ``AGP_...`` placeholders the model saw.
    """

    def __init__(self, aliases: dict[str, str], text: bool = True) -> None:
        self.text = text
        self.plain = replacements(aliases)
        self.escaped = replacements({alias: json.dumps(raw, ensure_ascii=False)[1:-1] for alias, raw in aliases.items()})
        self.prefixes = {alias[:end] for alias in aliases for end in range(1, len(alias))}
        self.max_prefix = max(map(len, self.prefixes), default=0)

    def value(self, value, key: str = "", tool: bool = False):
        if isinstance(value, str):
            if key in ("arguments", "partial_json"):
                return self.escaped(value)
            return self.plain(value) if tool or self.text else value
        if isinstance(value, list):
            return [self.value(item, key, tool) for item in value]
        if isinstance(value, dict):
            if value.get("type") in ("thinking", "redacted_thinking", "thinking_delta", "signature_delta"):
                return value.copy()
            tool = tool or value.get("type") in ("tool_use", "function_call")
            rename = self.plain if tool or self.text else (lambda name: name)
            return {rename(name): item if name == "encrypted_content" else self.value(item, name, tool)
                    for name, item in value.items()}
        return value

    def feed(self, earlier: str, delta: str, json_fragment: bool) -> tuple[str, str]:
        combined = earlier + delta
        if not json_fragment and not self.text:
            return combined, ""
        length = min(len(combined), self.max_prefix)
        for offset in range(length, 0, -1):
            if combined[-offset:] in self.prefixes:
                transform = self.escaped if json_fragment else self.plain
                return transform(combined[:-offset]), combined[-offset:]
        transform = self.escaped if json_fragment else self.plain
        return transform(combined), ""


def frames(response):
    event = ""
    parts = []
    size = 0
    while line := response.readline(MAX_EVENT + 1):
        size += len(line)
        if size > MAX_EVENT:
            raise IntegrationError("An upstream stream event exceeded the limit.")
        line = line.decode("utf-8").rstrip("\r\n")
        if not line:
            if parts:
                yield event, "\n".join(parts)
            event, parts, size = "", [], 0
        elif line.startswith("event:"):
            event = line[6:].lstrip(" ")
        elif line.startswith("data:"):
            parts.append(line[5:].lstrip(" "))
    if parts:
        raise IntegrationError("The upstream stream ended mid-event.")


def encode_event(event: str, payload) -> bytes:
    head = f"event: {event}\n" if event else ""
    return (head + "data: " + json.dumps(payload, ensure_ascii=True, separators=(",", ":")) + "\n\n").encode()


class StreamingRestore:
    def __init__(self, provider: str, aliases: dict[str, str], remember=lambda data: None,
                 text: bool = True) -> None:
        self.provider = provider
        self.restore = Restore(aliases, text)
        self.remember = remember
        self.thinking: dict[int, dict] = {}
        self.tail = {}
        self.sequence = 0
        self.finished = False

    def _emit(self, event: str, data: dict) -> bytes:
        if self.provider == "openai" and "sequence_number" in data:
            data["sequence_number"] = self.sequence
            self.sequence += 1
        return encode_event(event, data)

    @staticmethod
    def _openai_key(kind: str, data: dict) -> tuple:
        return kind, data.get("output_index"), data.get("content_index", data.get("summary_index"))

    def _pending_keys(self, tag: str, item: dict) -> list[tuple]:
        if tag in {"message_stop", "response.completed", "response.failed", "response.incomplete", "error"}:
            self.finished = True
            return list(self.tail)
        if self.provider == "anthropic" and tag == "content_block_stop":
            return [key for key in self.tail if key[0] == item.get("index")]
        if tag.endswith(".done"):
            kind = tag.removesuffix(".done")
            if kind in OPENAI_LANES:
                return [self._openai_key(kind, item)]
            if kind == "response.output_item":
                return [key for key in self.tail if key[1] == item.get("output_index")]
        return []

    def process(self, event: str, data: dict):
        tag = data.get("type") or event
        if not isinstance(tag, str):
            raise IntegrationError("Invalid upstream event type.")
        self._remember_reasoning(tag, data)
        for key in self._pending_keys(tag, data):
            if key in self.tail:
                tail, template, field, last_event = self.tail.pop(key)
                if field == "delta":
                    template[field] = tail
                else:
                    template["delta"][field] = tail
                yield self._emit(last_event, template)

        rendered = self.restore.value(data)
        kind = tag.removesuffix(".delta")
        delta = data.get("delta")
        if self.provider == "openai" and tag.endswith(".delta") and kind in OPENAI_LANES:
            if not isinstance(delta, str):
                raise IntegrationError("Unexpected OpenAI text delta.")
            key, field, escaped = self._openai_key(kind, data), "delta", OPENAI_LANES[kind]
            available, tail = self.restore.feed(self.tail.pop(key, ("",))[0], delta, escaped)
            rendered[field] = available
        elif self.provider == "anthropic" and tag == "content_block_delta" and isinstance(delta, dict):
            delta_type = delta.get("type")
            if delta_type in ("thinking_delta", "signature_delta"):
                yield self._emit(event, rendered)
                return
            if delta_type not in ANTHROPIC_LANES:
                raise IntegrationError("The upstream sent an unsupported Anthropic delta.")
            field, escaped = ANTHROPIC_LANES[delta_type]
            if not isinstance(delta.get(field), str):
                raise IntegrationError("Unexpected Anthropic text delta.")
            key = (data.get("index"), delta_type)
            available, tail = self.restore.feed(self.tail.pop(key, ("",))[0], delta[field], escaped)
            rendered["delta"][field] = available
        else:
            if isinstance(delta, str) and self.provider == "openai":
                raise IntegrationError("The upstream sent an unsupported OpenAI delta.")
            yield self._emit(event, rendered)
            return

        if tail:
            template = self.restore.value(data)
            self.tail[key] = (tail, template, field, event)
        yield self._emit(event, rendered)

    def _remember_reasoning(self, tag: str, data: dict) -> None:
        if self.provider == "openai":
            if tag in ("response.output_item.done", "response.completed", "response.incomplete"):
                self.remember(data)
            return
        index = data.get("index")
        if type(index) is not int:
            return
        if tag == "content_block_start":
            block = data.get("content_block")
            if isinstance(block, dict) and block.get("type") == "thinking":
                self.thinking[index] = {
                    "type": "thinking", "thinking": block.get("thinking", ""), "signature": block.get("signature", ""),
                }
            elif isinstance(block, dict) and block.get("type") == "redacted_thinking":
                self.remember(block)
        elif tag == "content_block_delta" and index in self.thinking:
            delta = data.get("delta")
            if isinstance(delta, dict):
                for name in ("thinking", "signature"):
                    if delta.get("type") == f"{name}_delta" and isinstance(delta.get(name), str):
                        current = self.thinking[index]
                        current[name] += delta[name]
                        if len(current[name]) > MAX_EVENT:
                            raise IntegrationError("The upstream reasoning block exceeded the limit.")
        elif tag == "content_block_stop" and index in self.thinking:
            self.remember(self.thinking.pop(index))

    def stream(self, response):
        for event, raw in frames(response):
            if raw == "[DONE]":
                if self.tail:
                    raise IntegrationError("The upstream ended with unfinished deltas.")
                self.finished = True
                yield b"data: [DONE]\n\n"
                continue
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise IntegrationError("Invalid upstream stream event.")
            yield from self.process(event, data)
        if not self.finished or self.tail:
            raise IntegrationError("The upstream ended before finishing the response.")
