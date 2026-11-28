"""``python -m airgap sanitize|restore --in DIR --out DIR --map mapping.json``"""
from .cli import main

raise SystemExit(main())
