"""Shared helpers for the dev harness: paths, folds, label loading, file-format classes.

Nothing here touches the gateway except the optional import in ``import_gateway``.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BENCH = ROOT / "bench" / "dev"
RESULTS = ROOT / "results"
FOLD_NAMES = "ABCD"
SYNTH_PREFIX = "synth"


def weight(mutation: str) -> float:
    """Same weighting as organizers/score.py: plain = 1, anything mutated or synthetic = 2."""
    return 1.0 if mutation == "none" else 2.0


def fold_of(repo_id: str) -> str:
    return FOLD_NAMES[int(hashlib.sha1(repo_id.encode("utf-8")).hexdigest(), 16) % 4]


def fold_members(fold: str) -> set[str]:
    """'A'..'D', 'ABC' (any union of letters) or 'all' -> set of fold letters."""
    if fold in ("", "all"):
        return set(FOLD_NAMES)
    letters = set(fold.upper())
    if not letters <= set(FOLD_NAMES):
        raise ValueError(f"unknown fold {fold!r}")
    return letters


def repo_ids(bench: Path) -> list[str]:
    return sorted(p.name.removesuffix(".labels.json") for p in bench.glob("*.labels.json"))


def repos_in_fold(bench: Path, fold: str) -> list[str]:
    letters = fold_members(fold)
    return [r for r in repo_ids(bench) if fold_of(r) in letters]


def load_labels(bench: Path, repo_id: str) -> dict:
    return json.loads((bench / f"{repo_id}.labels.json").read_text(encoding="utf-8"))


def is_holdout(fold: str) -> bool:
    """True when the selection includes fold D: then only aggregated numbers may be shown."""
    return "D" in fold_members(fold)


_EXT_FMT = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript",
    ".tsx": "typescript", ".jsx": "javascript", ".java": "java", ".kt": "kotlin", ".go": "go", ".rb": "ruby",
    ".php": "php", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp", ".cs": "csharp",
    ".rs": "rust", ".swift": "swift", ".scala": "scala", ".sh": "shell", ".bash": "shell", ".json": "json",
    ".yaml": "yaml", ".yml": "yaml", ".toml": "toml", ".ini": "ini", ".cfg": "ini", ".conf": "conf",
    ".env": "env", ".properties": "properties", ".xml": "xml", ".md": "markdown", ".rst": "markdown",
    ".txt": "text", ".csv": "csv", ".log": "log", ".tf": "hcl", ".hcl": "hcl", ".sql": "sql", ".html": "html",
    ".pem": "pem", ".key": "pem", ".crt": "pem", ".ipynb": "notebook",
}
_NAME_FMT = {"dockerfile": "dockerfile", ".env": "env", ".npmrc": "ini", ".netrc": "conf", "makefile": "make"}


def fmt_of(path: str) -> str:
    """Coarse file-format class from the file name only (independent of the gateway's own classifier)."""
    p = Path(path)
    name = p.name.lower()
    if name in _NAME_FMT:
        return _NAME_FMT[name]
    if name.startswith(".env"):
        return "env"
    return _EXT_FMT.get(p.suffix.lower(), p.suffix.lower().lstrip(".") or "noext")


def pct(a: float, b: float) -> str:
    return f"{a:g}/{b:g} = {100 * a / b:.2f}%" if b else "0/0"


def import_gateway():
    """Put gateway/ on sys.path. Returns the airgap package or raises ImportError with a short message."""
    gw = str(ROOT / "gateway")
    if gw not in sys.path:
        sys.path.insert(0, gw)
    import airgap  # noqa: F401
    return airgap


def import_score():
    """Import organizers/score.py read-only (for ``aggregate``)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("organizers_score", ROOT / "organizers" / "score.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
