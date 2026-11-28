"""pytest setup: make the gateway package importable. Run with: .venv/bin/python -m pytest dev/tests -q"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "gateway"))
