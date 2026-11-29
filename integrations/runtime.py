"""Shared AirGap handoff for the optional integrations."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import difflib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "demo" / "fixture"
MAX_INPUT = 64_000
DEFAULT_TASK = "Increase the retry limit from 2 to 3 in config.py."


class IntegrationError(Exception):
    pass


MELLUM_SETTINGS = ("MELLUM_KEY", "MELLUM_URL")
ENV_FILE = ROOT / ".env"


def mellum_settings(env_file: Path | None = None) -> dict[str, str]:
    """MELLUM_KEY / MELLUM_URL from the environment, else from the repo's git-ignored .env file.

    The values are only ever put into the environment of the gateway subprocess, never into this
    process's environment, so a downstream agent cannot inherit them.
    """
    found = {name: os.environ[name].strip() for name in MELLUM_SETTINGS if os.environ.get(name, "").strip()}
    if "MELLUM_KEY" in found:
        return found
    try:
        lines = (env_file or ENV_FILE).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return found
    for line in lines:
        line = line.strip()
        if line.startswith("export "):
            line = line[7:].lstrip()
        name, sep, value = line.partition("=")
        name, value = name.strip(), value.strip()
        if not sep or name not in MELLUM_SETTINGS or name in found:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        if value:
            found[name] = value
    return found


class Cancelled(IntegrationError):
    pass


def check_cancel(cancel: threading.Event | None) -> None:
    if cancel is not None and cancel.is_set():
        raise Cancelled("The turn was cancelled.")


def command(argv: list[str], *, cwd: Path, env: dict[str, str], timeout: float,
            data: str | None = None, cancel: threading.Event | None = None) -> subprocess.CompletedProcess:
    check_cancel(cancel)
    end = time.monotonic() + timeout
    try:
        with subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", errors="replace",
        ) as process:
            pending = data
            try:
                while True:
                    check_cancel(cancel)
                    remaining = end - time.monotonic()
                    if remaining <= 0:
                        raise IntegrationError(f"{Path(argv[0]).name} timed out.")
                    try:
                        stdout, stderr = process.communicate(pending, timeout=min(remaining, 0.25))
                        return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)
                    except subprocess.TimeoutExpired:
                        pending = None
            except (IntegrationError, KeyboardInterrupt):
                process.kill()
                process.communicate()
                raise
    except FileNotFoundError as exc:
        raise IntegrationError(f"Executable not found: {Path(argv[0]).name}.") from exc


def gateway(action: str, source: Path, target: Path, mapping: Path, *,
            mellum: bool = False, cancel: threading.Event | None = None,
            timeout: float = 32, budget: float = 24) -> None:
    env = os.environ.copy()
    for name in ("GATEWAY_CACHE_DIR", "GATEWAY_DETECTOR", "GATEWAY_REPORT"):
        env.pop(name, None)
    for name in MELLUM_SETTINGS:
        env.pop(name, None)
    if mellum:
        settings = mellum_settings()
        if "MELLUM_KEY" not in settings:
            raise IntegrationError("Set MELLUM_KEY (environment or the repo's .env) to enable Mellum2 in AirGap.")
        env.update(settings)
    env.update(GATEWAY_UNASKED="mask", GATEWAY_LOG="info")
    if mellum:
        env["GATEWAY_BUDGET_S"] = str(budget)
    result = command(
        [sys.executable, "-B", str(ROOT / "gateway" / "gateway.py"), action,
         "--in", str(source), "--out", str(target), "--map", str(mapping)],
        cwd=ROOT, env=env, timeout=timeout, cancel=cancel,
    )
    fatal = ("detection failed", "detection not done", "sanitize failed", "restore failed", "mode=copy")
    if result.returncode or any(marker in result.stderr for marker in fatal):
        raise IntegrationError(f"AirGap {action} failed. The integration stopped.")
    if not target.is_dir() or not mapping.is_file():
        raise IntegrationError(f"AirGap {action} did not produce its required output.")


def workspace_file(root: Path, name: str) -> Path:
    rel = PurePosixPath(name)
    if rel.is_absolute() or "\\" in name or not rel.parts or ".." in rel.parts:
        raise IntegrationError("Use a file path relative to the workspace.")
    if (any(part.startswith(".") for part in rel.parts) or rel.suffix.lower() in {".env", ".key", ".pem"}
            or rel.name in {"id_rsa", "id_ed25519"}):
        raise IntegrationError("Select a regular visible source file.")
    current = root
    for part in rel.parts:
        current /= part
        if current.is_symlink():
            raise IntegrationError("The integration accepts regular files without symlinks.")
    if not current.is_file():
        raise IntegrationError(f"Workspace file does not exist: {name}.")
    return current


def text_file(path: Path, limit: int = MAX_INPUT) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit or b"\0" in data:
        raise IntegrationError("The selected file exceeds the integration's text input limit.")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntegrationError("Select a UTF-8 source file for this integration.") from exc
    return data


def write_back(path: Path, expected: bytes, edited: bytes) -> None:
    if path.is_symlink() or path.read_bytes() != expected:
        raise IntegrationError("The original file changed during the turn. Run it again.")
    mode = stat.S_IMODE(path.stat().st_mode)
    staged = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            staged = Path(stream.name)
            stream.write(edited)
        staged.chmod(mode)
        if path.is_symlink() or path.read_bytes() != expected:
            raise IntegrationError("The original file changed during the turn. Run it again.")
        os.replace(staged, path)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


def parse_reply(text: str) -> dict:
    text = text.strip()
    if text.startswith("```") and text.endswith("```"):
        text = "\n".join(text.splitlines()[1:-1])
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise IntegrationError("The agent did not return the requested JSON edit.") from exc
    if not isinstance(obj, dict) or set(obj) != {"summary", "old", "new"} or not all(
        isinstance(value, str) for value in obj.values()
    ):
        raise IntegrationError("The agent did not return the requested JSON edit.")
    if len(text.encode()) > MAX_INPUT or (not obj["old"] and obj["new"]):
        raise IntegrationError("The proposed edit exceeds the integration's limits.")
    return obj


def mask_known_values(prompt: str, mapping: Path) -> str:
    pairs = json.loads(mapping.read_text(encoding="utf-8"))
    known = {value: surrogate for surrogate, value in pairs.items() if value}
    if not known:
        return prompt
    protected = sorted(pairs, key=len, reverse=True)
    originals = sorted(known, key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(item) for item in protected + originals))
    return pattern.sub(lambda match: known.get(match[0], match[0]), prompt)


@dataclass(frozen=True)
class Turn:
    summary: str
    diff: str
    applied: bool


def run_turn(*, workspace: Path, filename: str, prompt: str, agent: Callable[[str, Path], str],
             apply: bool = False, mellum: bool = False, show_request: Callable[[str], None] | None = None,
             cancel: threading.Event | None = None) -> Turn:
    root = workspace.resolve(strict=True)
    original = workspace_file(root, filename)
    lines = text_file(original)
    if len(lines) + len(prompt.encode()) > MAX_INPUT:
        raise IntegrationError("The file and prompt together exceed the text input limit.")

    with tempfile.TemporaryDirectory(prefix="airgap-integration-") as tmp:
        directory = Path(tmp)
        source, masked, restored = (directory / key for key in ("source", "masked", "restored"))
        mapping = directory / "mapping.json"
        rel = Path("workspace") / filename
        (source / rel).parent.mkdir(parents=True)
        (source / rel).write_bytes(lines)
        (source / "user-prompt.md").write_bytes(prompt.encode())
        gateway("sanitize", source, masked, mapping, mellum=mellum, cancel=cancel)

        shadow = masked / rel
        masked_text = text_file(shadow).decode()
        masked_task = mask_known_values(text_file(masked / "user-prompt.md").decode(), mapping)
        request = (
            "Make at most one contiguous edit to the supplied file. Return JSON with exactly "
            'three string fields: "summary", "old", and "new". "old" must match a unique '
            'substring of the masked source exactly. For a reply without edits, set "old" '
            'and "new" to empty strings. Preserve all unrelated text.\n\n'
            f"Task:\n{masked_task}\n\nMasked file ({filename}):\n{masked_text}"
        )
        if show_request is not None:
            show_request(request)
        check_cancel(cancel)
        reply = parse_reply(agent(request, masked / "workspace"))
        if reply["old"]:
            if masked_text.count(reply["old"]) != 1:
                raise IntegrationError("The old text must match exactly one location in the masked file.")
            shadow.write_bytes(masked_text.replace(reply["old"], reply["new"], 1).encode())
        (masked / "agent-summary.txt").write_bytes(reply["summary"].encode())
        gateway("restore", masked, restored, mapping, cancel=cancel)

        edited = text_file(restored / rel)
        summary = text_file(restored / "agent-summary.txt").decode()
        before, after = lines.decode().splitlines(keepends=True), edited.decode().splitlines(keepends=True)
        diff = "".join(difflib.unified_diff(before, after, f"a/{filename}", f"b/{filename}", n=0))
        check_cancel(cancel)
        if apply and diff:
            write_back(workspace_file(root, filename), lines, edited)
        return Turn(summary, diff, bool(apply and diff))
