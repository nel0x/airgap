"""Byte-exact ingest and output (spec 6.1, 9.5).

Files are read as bytes and decoded with UTF-8 ``surrogateescape``; writing reverses that, so every byte
survives. The directory walk mirrors the scorer (``Path.rglob('*')`` + ``is_file()``): dotfiles are included,
symlinks to files are read through, symlinked directories are not descended into.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

from .model import FileInfo
from .util import log

BINARY_SNIFF = 8192
_CONTROL = bytes(b for b in range(32) if b not in (8, 9, 10, 12, 13, 27)) + b"\x7f"
_EOL = re.compile(r"\r\n|\r|\n")


def decode(raw: bytes) -> str:
    return raw.decode("utf-8", "surrogateescape")


def encode(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


def is_binary(raw: bytes) -> bool:
    """NUL byte in the first 8 KiB or more than 30 % control characters there (spec 6.1.3)."""
    head = raw[:BINARY_SNIFF]
    if not head:
        return False
    if b"\x00" in head:
        return True
    ctrl = len(head) - len(head.translate(None, _CONTROL))
    return ctrl > 0.3 * len(head)


def line_starts(text: str) -> list[int]:
    """Offset of the first char of each line; LF, CRLF and lone CR all end a line."""
    starts = [0]
    starts.extend(m.end() for m in _EOL.finditer(text))
    return starts


def make_fileinfo(rel: str, raw: bytes) -> FileInfo:
    text = decode(raw)
    return FileInfo(rel=rel, raw=raw, text=text, binary=is_binary(raw), line_starts=line_starts(text))


def list_files(src: Path) -> list[tuple[str, str]]:
    """(rel posix path, absolute path) of every regular file (or symlink to one) below src, sorted by rel."""
    src = Path(src)
    out = []

    def onerror(exc):
        log(f"walk error: {type(exc).__name__}", "warn")

    for dirpath, dirnames, filenames in os.walk(src, followlinks=False, onerror=onerror):
        dirnames.sort()
        for name in filenames:
            p = os.path.join(dirpath, name)
            try:
                if not os.path.isfile(p):        # broken symlink, fifo, socket ...
                    continue
            except OSError:
                continue
            rel = os.path.relpath(p, src).replace(os.sep, "/")
            out.append((rel, p))
    out.sort(key=lambda t: t[0])
    return out


def read_repo(src: Path) -> list[FileInfo]:
    files = []
    for rel, p in list_files(src):
        try:
            with open(p, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            log(f"cannot read a file: {type(exc).__name__}", "warn")
            continue
        files.append(make_fileinfo(rel, raw))
    return files


def write_file(dst: Path, rel: str, data: bytes) -> None:
    p = Path(dst) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.is_symlink():
        p.unlink()
    with open(p, "wb") as fh:
        fh.write(data)


def write_mapping(path: Path, mapping: dict[str, str]) -> None:
    """Atomic: temp file in the same directory, then rename. ``ensure_ascii`` keeps lone surrogates as \\udcXX.

    The file is left world-readable (0644): in scoring the container writes it as root and the scorer
    reads it from the host, a 0600 root-owned file would be unreadable there.
    """
    path = Path(path)
    data = json.dumps(mapping, ensure_ascii=True, indent=0, sort_keys=True).encode("ascii")
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".mapping.", suffix=".tmp")
    except OSError:
        with open(path, "wb") as fh:
            fh.write(data)
        return
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_mapping(path: Path) -> dict[str, str]:
    with open(path, "rb") as fh:
        data = json.loads(fh.read().decode("utf-8", "surrogateescape") or "{}")
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}
