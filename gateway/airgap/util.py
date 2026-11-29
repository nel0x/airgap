"""Small shared helpers: environment, logging without values, deadline, entropy and alphabet classes."""
from __future__ import annotations

import math
import os
import sys
import time
from collections import Counter

HEX = frozenset("0123456789abcdefABCDEF")
B64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=")
_LEVELS = {"debug": 0, "info": 1, "warn": 2, "error": 3, "off": 9}


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def log(msg: str, level: str = "info") -> None:
    """stderr only. Callers pass counters, timings, ids and paths - never candidate values."""
    if _LEVELS.get(level, 1) >= _LEVELS.get(env("GATEWAY_LOG", "info").lower(), 1):
        print(f"[airgap] {msg}", file=sys.stderr, flush=True)


BUDGET_S, FINALIZE_S, HARD_S = 190.0, 220.0, 250.0


class Deadline:
    """Global time budget measured from process start (spec section 10.1)."""

    def __init__(self, t0: float | None = None):
        self.t0 = time.monotonic() if t0 is None else t0
        # The limit is 300 s per repo, container start included, on a machine we do not know. A repo over the limit
        # loses every secret, a shorter Mellum2 phase only leaves a few more values masked unasked: so the whole
        # schedule keeps 50 s of the limit free (a full run with Mellum2 had its slowest repos at 250-264 s under
        # the earlier schedule, which ended 30 s later).
        self.finalize_at = self.t0 + FINALIZE_S                            # phase 3 must have started
        self.hard = self.t0 + HARD_S                                       # write whatever exists
        # no new Mellum request after this (GATEWAY_BUDGET_S may shorten it, never push it into the reserve)
        self.mellum_end = self.t0 + min(env_float("GATEWAY_BUDGET_S", BUDGET_S), FINALIZE_S - 20.0)

    def elapsed(self) -> float:
        return time.monotonic() - self.t0

    def left(self, until: float | None = None) -> float:
        return (self.hard if until is None else until) - time.monotonic()


def entropy(s: str) -> float:
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def alphabet_class(s: str) -> str:
    """hex | digits | base64 | base64url | alnum | symbols | unicode"""
    if not s:
        return "alnum"
    chars = set(s)
    if any(ord(c) > 127 for c in chars):
        return "unicode"
    if chars <= frozenset("0123456789"):
        return "digits"
    if chars <= HEX:
        return "hex"
    if s.isalnum():
        return "alnum"
    if chars <= B64:
        return "base64"
    if chars <= B64URL:
        return "base64url"
    return "symbols"


def char_classes(s: str) -> int:
    """Number of character classes present: lower, upper, digit, other."""
    return (any(c.islower() for c in s) + any(c.isupper() for c in s) + any(c.isdigit() for c in s)
            + any(not c.isalnum() for c in s))


def context(fi, line: int, radius: int = 10, width: int = 240) -> str:
    """Numbered lines around a 1-based line of a FileInfo, each cut to ``width`` characters."""
    lo, hi = max(1, line - radius), min(len(fi.line_starts), line + radius)
    return "\n".join(f"{n:>5}| {fi.line_text(n)[:width]}" for n in range(lo, hi + 1))
