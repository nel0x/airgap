"""Apply the gateway to supported provider payloads and retain aliases locally."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import secrets
import tempfile
import threading

from integrations.runtime import IntegrationError, gateway


MAX_FIELDS = 16_384
MAX_NODES = 100_000
MAX_ALIASES = 2048
MAX_DEPTH = 128
MAX_RECEIPTS = 2048
CODE_LINE = re.compile(r"(?m)^\s*(?:(?:export|let|const|var)\s+)?\w+\s*=")
# Line-number gutter of numbered file listings: Claude Code's Read tool, `cat -n`, `nl -ba`.
GUTTER = re.compile(r"[ \t]*(\d{1,9})(?:\t|→)")
# Search hits: `path:12:line` / `path-12-line` (grep -n, ripgrep, Claude Code's Grep tool) and
# `path:line` without numbers. The path needs a file extension or a slash.
SEARCH_NUMBERED = re.compile(r"[^\s:]+[:-]\d{1,9}[:-]")
SEARCH_PATH = re.compile(r"(?:[^\s:]*/[^\s:]*|[^\s:/]+\.[A-Za-z0-9]{1,10}):")
ALIAS = re.compile(r"AGP_[0-9a-f]{32}")
CONTROL = frozenset({
    "type", "role", "model", "id", "call_id", "tool_use_id", "item_id",
    "status", "effort", "verbosity", "truncation", "service_tier", "stop_reason", "name",
    "required", "$ref", "$schema",
})
MODEL_SETTINGS_NUMBERS = frozenset({
    "max_tokens", "max_output_tokens", "max_tool_calls", "temperature", "top_p", "top_k",
})
SCHEMA_NUMBERS = frozenset({
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
    "minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties",
    "minContains", "maxContains",
})
PROTOCOL_KEYS = CONTROL | MODEL_SETTINGS_NUMBERS | SCHEMA_NUMBERS | frozenset({
    "messages", "system", "input", "instructions", "content", "text", "output", "tools",
    "tool_choice", "arguments", "metadata", "stream",
    "thinking", "reasoning", "summary", "parameters", "input_schema", "description", "properties",
    "additionalProperties", "items", "default", "enum", "const", "anyOf", "oneOf", "allOf",
    "$defs", "definitions", "strict", "cache_control", "include", "store", "is_error",
    "stop_sequences", "parallel_tool_calls", "format", "schema",
    "budget_tokens", "encrypted_content", "output_config",
})
FIXED_VALUES = {
    "type": frozenset({
        "text", "input_text", "output_text", "tool_use", "tool_result", "custom",
        "message", "function", "function_call", "function_call_output", "reasoning",
        "adaptive", "enabled", "disabled", "ephemeral", "auto", "any", "tool", "none",
        "object", "array", "string", "number", "integer", "boolean", "null",
        "json_schema", "json_object",
    }),
    "role": frozenset({"user", "assistant", "developer", "system"}),
    "status": frozenset({"completed", "in_progress", "incomplete"}),
    "effort": frozenset({"none", "minimal", "low", "medium", "high", "xhigh", "max"}),
    "verbosity": frozenset({"low", "medium", "high"}),
    "truncation": frozenset({"auto", "disabled"}),
    "service_tier": frozenset({"auto", "default", "flex", "priority", "scale"}),
    "stop_reason": frozenset({"end_turn", "max_tokens", "stop_sequence", "tool_use", "pause_turn", "refusal"}),
    "required": PROTOCOL_KEYS,
}
FORBIDDEN_FIELDS = frozenset({
    "mcp_servers", "file_data", "file_id", "image_url", "audio", "vector_store_ids",
    "conversation", "previous_response_id", "partial_images",
})
FORBIDDEN_TYPES = frozenset({
    "image", "input_image", "document", "input_file", "input_audio", "audio",
    "file_search", "web_search", "web_search_preview", "computer", "computer_use_preview",
    "image_generation", "code_interpreter", "mcp", "item_reference", "compaction",
})
OPAQUE_BLOCK_FIELDS = {
    "thinking": ("thinking", "signature"),
    "redacted_thinking": ("data",),
}


def opaque_receipt(value: dict) -> bytes | None:
    tag = value.get("type")
    keys = OPAQUE_BLOCK_FIELDS.get(tag if isinstance(tag, str) else "")
    if not keys or not all(isinstance(value.get(key), str) for key in keys) or not value[keys[-1]]:
        return None
    # Omitted thinking has no text but still has a nonempty signature.
    return hashlib.sha256(json.dumps([tag, *(value[key] for key in keys)]).encode()).digest()


def encrypted_receipt(value: str) -> bytes:
    return hashlib.sha256(b"encrypted-reasoning\0" + value.encode()).digest()


def replacements(pairs: dict[str, str]):
    if not pairs:
        return lambda text: text
    ordered = sorted(pairs, key=len, reverse=True)
    pattern = re.compile("|".join(map(re.escape, ordered)))
    return lambda text: pattern.sub(lambda match: pairs[match[0]], text)


def line_gutters(text: str) -> list[str] | None:
    """Return the per-line gutters of a file listing or search result, or None.

    Tool output like ``     1\\ta = "x"`` or ``config.py:1:a = "x"`` does not look like code to the
    gateway, so secrets in a file the agent read or searched were forwarded unmasked. The gutters are
    removed before detection and put back afterwards, so the bytes stay identical.

    Numbered listings: lines without a gutter (a note the client appended) stay unchanged, and the
    numbers must count up by one, so tab-separated data with a numeric first column is left alone.
    Search results: every nonempty line except ``--`` separators must carry the same kind of prefix.
    """
    lines = text.split("\n")
    gutters, numbers = [], []
    for line in lines:
        match = GUTTER.match(line)
        gutters.append(match[0] if match else "")
        if match:
            numbers.append(int(match[1]))
    if numbers and all(b == a + 1 for a, b in zip(numbers, numbers[1:])) and (len(numbers) > 1 or gutters[0]):
        return gutters
    hits = [line for line in lines if line and line != "--"]
    if len(lines) < 2 or not hits:
        return None
    for pattern in (SEARCH_NUMBERED, SEARCH_PATH):
        if all(pattern.match(line) for line in hits):
            return [match[0] if line != "--" and (match := pattern.match(line)) else "" for line in lines]
    return None


def strip_gutters(text: str, gutters: list[str]) -> str:
    return "\n".join(line[len(gutter):] for line, gutter in zip(text.split("\n"), gutters))


def add_gutters(text: str, gutters: list[str]) -> str:
    lines = text.split("\n")
    if len(lines) != len(gutters):
        raise IntegrationError("AirGap changed the line structure of a file listing. Request blocked.")
    return "\n".join(gutter + line for gutter, line in zip(gutters, lines))


def validate_request(provider: str, payload: dict) -> None:
    source = payload.get("messages" if provider == "anthropic" else "input")
    if not isinstance(source, (str, list)) or not source:
        raise IntegrationError("The request must contain text messages or local tool results.")
    if provider == "anthropic" and not isinstance(source, list):
        raise IntegrationError("Anthropic messages must be an array.")
    if payload.get("background"):
        raise IntegrationError("Background requests are outside this proxy profile.")
    tools = payload.get("tools") or []
    if not isinstance(tools, list):
        raise IntegrationError("Tools must be an array of local function declarations.")
    for tool in tools:
        if not isinstance(tool, dict) or tool.get("type") not in (
            ("function",) if provider == "openai" else (None, "custom")
        ):
            raise IntegrationError("Only local function tools are supported.")
    include = payload.get("include") or []
    if not isinstance(include, list) or any(item != "reasoning.encrypted_content" for item in include):
        raise IntegrationError("The include option is outside this proxy profile.")


@dataclass(frozen=True)
class Field:
    value: str
    key: str
    control: bool
    numeric: bool = False

    def to_file(self, pos: int, value: str) -> tuple[str, str, str]:
        prefix = ""
        if ("\n" not in value and re.fullmatch(r"[\w-]{1,64}", self.key)
                and (not self.control or self.key not in CONTROL)
                and self.key not in {"text", "content", "input", "output", "instructions"}):
            prefix = f"{self.key}: "
        suffix = "py" if not prefix and CODE_LINE.search(value) else "txt"
        return f"{pos}.{suffix}", prefix, prefix + value


class FieldTable:
    def __init__(self) -> None:
        self.fields: list[Field] = []
        self.indices: dict[Field, int] = {}
        self.nodes = 0

    def visit(self, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise IntegrationError(f"The request exceeds the JSON nesting limit ({MAX_DEPTH}).")
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise IntegrationError(f"The request exceeds the JSON node limit ({MAX_NODES}).")

    def add(self, field: Field) -> int:
        index = self.indices.get(field)
        if index is not None:
            return index
        index = len(self.fields)
        if index >= MAX_FIELDS:
            raise IntegrationError(f"The request exceeds the distinct JSON field limit ({MAX_FIELDS}).")
        self.indices[field] = index
        self.fields.append(field)
        return index


@dataclass
class Node:
    """Reference a field while keeping the provider envelope intact."""

    index: int
    numeric: bool = False


@dataclass
class Arguments:
    value: object


def collect(value, fields: FieldTable, receipts: set[bytes], *, key: str = "", depth: int = 0,
            application_data: bool = False, schema: bool = False):
    fields.visit(depth)
    if isinstance(value, dict):
        if any(value.get(name) not in (None, "", [], {}) for name in FORBIDDEN_FIELDS & value.keys()):
            raise IntegrationError("The request contains opaque data or remote context.")
        tag = value.get("type")
        if not application_data and tag in ("thinking", "redacted_thinking"):
            if opaque_receipt(value) not in receipts:
                raise IntegrationError(
                    "The request contains reasoning from outside this protected session. Start a fresh conversation."
                )
            return {"type": tag, **{name: value[name] for name in OPAQUE_BLOCK_FIELDS[tag]}}
        if not application_data and isinstance(tag, str) and tag in FORBIDDEN_TYPES:
            raise IntegrationError("The request contains an unsupported content or tool block.")
        pairs = []
        for name, item in value.items():
            name_field = (Opaque(name) if not application_data and name in PROTOCOL_KEYS
                          else Node(fields.add(Field(name, "", not application_data))))
            if name == "encrypted_content" and item is not None:
                if (application_data or tag != "reasoning" or not isinstance(item, str)
                        or encrypted_receipt(item) not in receipts):
                    raise IntegrationError("The request contains encrypted data from outside this protected session.")
                pairs.append((name_field, Opaque(item)))
            else:
                child_data = (application_data or (tag == "tool_use" and name == "input")
                              or (depth == 0 and name == "metadata")
                              or (tag == "function_call_output" and name == "output" and isinstance(item, dict)))
                protocol_number = not child_data and type(item) in (int, float) and (
                    (depth == 0 and name in MODEL_SETTINGS_NUMBERS)
                    or (depth == 1 and key == "thinking" and name == "budget_tokens")
                    or (schema and name in SCHEMA_NUMBERS)
                )
                if protocol_number:
                    fields.visit(depth + 1)
                    pairs.append((name_field, item))
                else:
                    child_schema = schema or (
                        not child_data and depth == 2
                        and ((key == "tools" and name in {"input_schema", "parameters"})
                             or (key == "format" and name == "schema"))
                    )
                    pairs.append((name_field, collect(item, fields, receipts, key=name, depth=depth + 1,
                                                      application_data=child_data, schema=child_schema)))
        return ObjectFields(pairs)
    if isinstance(value, list):
        return [collect(item, fields, receipts, key=key, depth=depth + 1, application_data=application_data, schema=schema)
                for item in value]
    if not application_data and isinstance(value, str) and value in FIXED_VALUES.get(key, ()):
        return Opaque(value)
    if not application_data and isinstance(value, str) and key == "arguments" and value:
        try:
            nested = json.loads(value)
        except ValueError as exc:
            raise IntegrationError("Function arguments must be valid JSON.") from exc
        return Arguments(collect(nested, fields, receipts, depth=depth + 1, application_data=True))
    if isinstance(value, str) or type(value) in (int, float):
        if isinstance(value, str) and "\0" in value:
            raise IntegrationError("NUL bytes are outside the supported text profile.")
        numeric = not isinstance(value, str)
        control = numeric or (not application_data and key in CONTROL)
        return Node(fields.add(Field(str(value), key, control, numeric)), numeric)
    return value


@dataclass
class ObjectFields:
    entries: list[tuple[Node | Opaque, object]]


@dataclass
class Opaque:
    value: str


def rebuild(tree, texts: list[str]):
    if isinstance(tree, Node):
        value = texts[tree.index]
        return json.loads(value) if tree.numeric else value
    if isinstance(tree, ObjectFields):
        result = {}
        for name, item in tree.entries:
            resolved_name = rebuild(name, texts)
            if resolved_name in result:
                raise IntegrationError("Masking would merge two JSON keys. Request blocked.")
            result[resolved_name] = rebuild(item, texts)
        return result
    if isinstance(tree, Opaque):
        return tree.value
    if isinstance(tree, Arguments):
        return json.dumps(rebuild(tree.value, texts), ensure_ascii=False, separators=(",", ":"))
    if isinstance(tree, list):
        return [rebuild(item, texts) for item in tree]
    return tree


class Session:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.aliases: dict[str, str] = {}
        self.receipts: set[bytes] = set()

    def remember(self, payload) -> None:
        found = set()

        def visit(value):
            if isinstance(value, dict):
                receipt = opaque_receipt(value)
                if receipt is not None:
                    found.add(receipt)
                encrypted = value.get("encrypted_content")
                if value.get("type") == "reasoning" and isinstance(encrypted, str) and encrypted:
                    found.add(encrypted_receipt(encrypted))
                for child in value.values():
                    visit(child)
            elif isinstance(value, list):
                for child in value:
                    visit(child)

        visit(payload)
        if found:
            with self.lock:
                if len(self.receipts | found) > MAX_RECEIPTS:
                    raise IntegrationError("The protected session reached its reasoning limit.")
                self.receipts.update(found)

    def sanitize(self, provider: str, payload: dict, mellum: bool = False) -> tuple[dict, dict[str, str]]:
        validate_request(provider, payload)
        table = FieldTable()
        with self.lock:
            tree = collect(payload, table, self.receipts)
            fields = table.fields
            if any(alias not in self.aliases for field in fields for alias in ALIAS.findall(field.value)):
                raise IntegrationError("The request contains an alias from another or expired session.")
            return self._sanitize(tree, fields, mellum)

    def _sanitize(self, tree, fields: list[Field], mellum: bool) -> tuple[dict, dict[str, str]]:
        next_aliases = self.aliases.copy()
        by_value = {raw: alias for alias, raw in next_aliases.items()}
        resolve = replacements(next_aliases)
        with tempfile.TemporaryDirectory(prefix="airgap-proxy-") as tmp:
            root = Path(tmp)
            source, output, mapping = root / "input", root / "output", root / "mapping.json"
            source.mkdir()
            inputs, listings = [], []
            for i, field in enumerate(fields):
                value = resolve(field.value)
                gutters = None if field.control else line_gutters(value)
                inputs.append(field.to_file(i, strip_gutters(value, gutters) if gutters else value))
                listings.append(gutters)
            for name, _, text in inputs:
                (source / name).write_bytes(text.encode())
            gateway("sanitize", source, output, mapping, mellum=mellum)
            pairs = json.loads(mapping.read_bytes())
            to_alias = {}
            for temporary, raw in pairs.items():
                if not raw:
                    continue
                if raw not in by_value:
                    if len(next_aliases) >= MAX_ALIASES:
                        raise IntegrationError("The protected session reached its alias limit.")
                    alias = "AGP_" + secrets.token_hex(16)
                    while alias in next_aliases:
                        alias = "AGP_" + secrets.token_hex(16)
                    by_value[raw] = alias
                    next_aliases[alias] = raw
                to_alias[temporary] = by_value[raw]
            transform = replacements({**by_value, **to_alias, **{alias: alias for alias in next_aliases}})
            texts = []
            for field, (name, prefix, _), gutters in zip(fields, inputs, listings):
                masked = (output / name).read_bytes().decode()
                if not masked.startswith(prefix):
                    raise IntegrationError("AirGap encountered a sensitive field name.")
                detected = masked[len(prefix):]
                if field.numeric:
                    # Numeric application values are atomic. An alias may not change their type or a substring.
                    if detected != field.value or field.value in by_value:
                        raise IntegrationError("AirGap detected a sensitive numeric value in JSON data. Request blocked.")
                    texts.append(field.value)
                    continue
                transformed = transform(detected)
                if gutters:
                    transformed = add_gutters(transformed, gutters)
                if field.control and transformed != field.value:
                    kind = field.key if field.key in CONTROL else "JSON object key"
                    raise IntegrationError(f"A protocol field needs masking ({kind}). Request blocked.")
                if any(alias not in next_aliases for alias in ALIAS.findall(transformed)):
                    raise IntegrationError("The request contains an alias from another or expired session.")
                texts.append(transformed)
            rebuilt = rebuild(tree, texts)
        self.aliases = next_aliases
        return rebuilt, next_aliases.copy()
