"""A masked shadow copy of a whole workspace, kept in sync in both directions.

The downstream agent works only inside the shadow copy. AirGap sanitizes the workspace into it once,
re-masks files the user changes between turns, and restores the files the agent changed back into the
real workspace after each turn. Surrogates stay stable for the whole session: one raw value keeps one
surrogate, so the agent's conversation stays consistent across turns.

Everything that is not plain text below the workspace is left out of the shadow copy (binary files,
symlinks, VCS metadata, dependency and cache directories, editor and agent configuration). The agent
never sees those files, and nothing it writes there is copied back.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tempfile
import threading

from runtime import IntegrationError, gateway


SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".jj", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".tox", ".nox", ".gradle", ".idea", ".vscode", ".claude", ".codex",
    ".fleet", ".next", ".nuxt", "dist", "build", "target", ".terraform", ".DS_Store",
})
MAX_FILE = 1_000_000
MAX_FILES = 5_000
MAX_TOTAL = 40_000_000
# Raw values at least this long are also replaced wherever they appear in the shadow copy, even where
# the detector did not flag them (another file, a later edit, the user's prompt).
MIN_KNOWN = 4
SANITIZE_TIMEOUT = 290.0
SANITIZE_BUDGET = 240.0


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode(data: bytes) -> str:
    return data.decode("utf-8", "surrogateescape")


def encode(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


def replacer(pairs: dict[str, str]):
    """Leftmost-longest replacement of every key in pairs.

    A regex over thousands of alternatives is slow, so each text first keeps only the keys it actually
    contains (a plain substring test). Keys that do not occur cannot match, so the result is the same.
    """
    if not pairs:
        return lambda text: text
    keys = sorted(pairs, key=len, reverse=True)

    def apply(text: str) -> str:
        present = [key for key in keys if key in text]
        if not present:
            return text
        pattern = re.compile("|".join(map(re.escape, present)))
        return pattern.sub(lambda match: pairs[match[0]], text)

    return apply


def scan(root: Path) -> tuple[dict[str, bytes], list[str]]:
    """Read every regular text file below root. Returns (files, skipped relative paths)."""
    files, skipped, total = {}, [], 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        kept = []
        for name in sorted(dirnames):
            if name in SKIP_DIRS or (here / name).is_symlink():
                skipped.append((here / name).relative_to(root).as_posix() + "/")
            else:
                kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            path = here / name
            rel = path.relative_to(root).as_posix()
            try:
                info = path.lstat()
            except OSError:
                skipped.append(rel)
                continue
            if name in SKIP_DIRS or not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
                skipped.append(rel)
                continue
            data = path.read_bytes()
            if b"\0" in data[:8192]:
                skipped.append(rel)
                continue
            total += len(data)
            files[rel] = data
            if len(files) > MAX_FILES or total > MAX_TOTAL:
                limit = (f"more than {MAX_FILES} text files" if len(files) > MAX_FILES
                         else f"more than {MAX_TOTAL // 1_000_000} MB of text")
                raise IntegrationError(
                    f"The workspace {root} has {limit} (stopped at {rel}). "
                    "Open the project folder itself, not a parent folder."
                )
    return files, skipped


def safe_relative(rel: str) -> PurePosixPath:
    path = PurePosixPath(rel)
    if path.is_absolute() or not path.parts or ".." in path.parts or "\\" in rel:
        raise IntegrationError("The agent produced a path outside the workspace.")
    if any(part in SKIP_DIRS for part in path.parts):
        raise IntegrationError("The agent wrote into a directory AirGap does not copy back.")
    return path


@dataclass(frozen=True)
class Change:
    rel: str
    old: bytes | None
    new: bytes | None
    status: str  # "applied" or "conflict"


@dataclass(frozen=True)
class Stats:
    files: int
    masked_files: int
    values: int
    skipped: int


class ShadowWorkspace:
    def __init__(self, root: Path, *, mellum: bool = False) -> None:
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir():
            raise IntegrationError("The workspace must be a directory.")
        self.mellum = mellum
        self.dir = Path(tempfile.mkdtemp(prefix="airgap-shadow-")).resolve()
        self.path = self.dir / "workspace"
        self.mapping: dict[str, str] = {}   # surrogate -> raw value
        self.real: dict[str, str] = {}      # rel -> digest of the real file at the last sync
        self.masked: dict[str, str] = {}    # rel -> digest of the shadow file at the last sync
        self.started = False
        self.lock = threading.Lock()

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)

    # Masking ---------------------------------------------------------------------------------------

    def _sanitize(self, files: dict[str, bytes], *, cancel=None, full: bool = False) -> dict[str, bytes]:
        if not files:
            return {}
        with tempfile.TemporaryDirectory(dir=self.dir, prefix="sanitize-") as tmp:
            source, output, mapping = Path(tmp) / "in", Path(tmp) / "out", Path(tmp) / "mapping.json"
            for rel, data in files.items():
                target = source / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            options = {"timeout": SANITIZE_TIMEOUT, "budget": SANITIZE_BUDGET} if full else {}
            gateway("sanitize", source, output, mapping, mellum=self.mellum, cancel=cancel, **options)
            pairs = json.loads(decode(mapping.read_bytes()) or "{}")
            by_raw = {raw: surrogate for surrogate, raw in self.mapping.items()}
            rename = {}
            for surrogate, raw in pairs.items():
                if not isinstance(surrogate, str) or not isinstance(raw, str) or not raw or surrogate == raw:
                    continue
                known = by_raw.get(raw)
                if known is not None:
                    if known != surrogate:
                        rename[surrogate] = known
                elif surrogate in self.mapping:
                    raise IntegrationError("AirGap produced a conflicting placeholder. Start a new session.")
                else:
                    self.mapping[surrogate] = raw
                    by_raw[raw] = surrogate
            known_values = replacer({raw: s for raw, s in by_raw.items() if len(raw) >= MIN_KNOWN})
            renamed = replacer(rename)
            result = {}
            for rel in files:
                produced = output / rel
                if not produced.is_file():
                    raise IntegrationError("AirGap sanitize did not produce every file. The turn stopped.")
                result[rel] = encode(known_values(renamed(decode(produced.read_bytes()))))
            return result

    def _restore(self, files: dict[str, bytes], *, cancel=None) -> dict[str, bytes]:
        if not files:
            return {}
        with tempfile.TemporaryDirectory(dir=self.dir, prefix="restore-") as tmp:
            source, output, mapping = Path(tmp) / "in", Path(tmp) / "out", Path(tmp) / "mapping.json"
            for rel, data in files.items():
                target = source / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            mapping.write_bytes(json.dumps(self.mapping, ensure_ascii=True).encode("ascii"))
            gateway("restore", source, output, mapping, cancel=cancel)
            return {rel: (output / rel).read_bytes() for rel in files}

    def restore_text(self, text: str) -> str:
        return replacer(self.mapping)(text)

    def mask_prompt(self, text: str, *, cancel=None) -> str:
        with self.lock:
            return decode(self._sanitize({"user-prompt.md": encode(text)}, cancel=cancel)["user-prompt.md"])

    # Workspace -> shadow ---------------------------------------------------------------------------

    def _write_shadow(self, rel: str, data: bytes) -> None:
        target = self.path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink():
            target.unlink()
        target.write_bytes(data)

    def start(self, *, cancel=None) -> Stats:
        with self.lock:
            files, skipped = scan(self.root)
            masked = self._sanitize(files, cancel=cancel, full=True)
            self.path.mkdir(parents=True, exist_ok=True)
            for rel, data in masked.items():
                self._write_shadow(rel, data)
                self.real[rel] = digest(files[rel])
                self.masked[rel] = digest(data)
            self.started = True
            changed = sum(1 for rel in files if masked[rel] != files[rel])
            return Stats(len(files), changed, len(self.mapping), len(skipped))

    def resync(self, *, cancel=None) -> list[str]:
        """Re-mask files the user changed in the real workspace since the last sync."""
        with self.lock:
            files, _ = scan(self.root)
            changed = {rel: data for rel, data in files.items() if self.real.get(rel) != digest(data)}
            masked = self._sanitize(changed, cancel=cancel)
            for rel, data in masked.items():
                self._write_shadow(rel, data)
                self.real[rel] = digest(files[rel])
                self.masked[rel] = digest(data)
            removed = [rel for rel in self.real if rel not in files]
            for rel in removed:
                (self.path / rel).unlink(missing_ok=True)
                self.real.pop(rel, None)
                self.masked.pop(rel, None)
            return sorted(changed) + sorted(removed)

    # Shadow -> workspace ---------------------------------------------------------------------------

    def _real_path(self, rel: str) -> Path:
        current = self.root
        for part in safe_relative(rel).parts:
            current = current / part
            if current.is_symlink():
                raise IntegrationError("AirGap does not write through symlinks.")
        return current

    @staticmethod
    def _replace(path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
        fd, staged = tempfile.mkstemp(dir=path.parent, prefix=".airgap-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
            os.chmod(staged, mode)
            os.replace(staged, path)
        except BaseException:
            Path(staged).unlink(missing_ok=True)
            raise

    def sync_back(self, *, cancel=None) -> list[Change]:
        """Restore what the agent changed in the shadow copy and write it into the real workspace."""
        with self.lock:
            shadow, _ = scan(self.path)
            edited = {rel: data for rel, data in shadow.items() if self.masked.get(rel) != digest(data)}
            deleted = [rel for rel in self.masked if rel not in shadow]
            restored = self._restore(edited, cancel=cancel)
            changes = []
            for rel in sorted(edited):
                target = self._real_path(rel)
                old = target.read_bytes() if target.is_file() else None
                if (digest(old) if old is not None else None) != self.real.get(rel):
                    changes.append(Change(rel, old, restored[rel], "conflict"))
                    continue
                self._replace(target, restored[rel])
                self.real[rel] = digest(restored[rel])
                self.masked[rel] = digest(edited[rel])
                changes.append(Change(rel, old, restored[rel], "applied"))
            for rel in sorted(deleted):
                target = self._real_path(rel)
                old = target.read_bytes() if target.is_file() else None
                if old is not None and digest(old) != self.real.get(rel):
                    changes.append(Change(rel, old, None, "conflict"))
                    continue
                target.unlink(missing_ok=True)
                self.real.pop(rel, None)
                self.masked.pop(rel, None)
                changes.append(Change(rel, old, None, "applied"))
            return changes
