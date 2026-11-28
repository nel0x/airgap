"""Launcher for the scorer: ``python gateway/gateway.py sanitize|restore --in DIR --out DIR --map FILE``."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from airgap.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
