"""Hand-written allow/deny lists, one entry per line in ``<name>.txt`` ('#' starts a comment).

Fixed list names (a missing file is an empty set, so every consumer must work without its list):
  tlds, public_domains, role_mailboxes, first_names, last_names, surrogate_first_names,
  surrogate_last_names, placeholder_words, example_values, common_words, common_credentials,
  infra_labels, public_labels, street_types
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

_DIR = Path(__file__).parent


@lru_cache(maxsize=None)
def load(name: str, lower: bool = True) -> frozenset[str]:
    try:
        lines = (_DIR / f"{name}.txt").read_text(encoding="utf-8").splitlines()
    except OSError:
        return frozenset()
    out = set()
    for line in lines:
        entry = line.split("#", 1)[0].strip()
        if entry:
            out.add(entry.lower() if lower else entry)
    return frozenset(out)
