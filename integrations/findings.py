"""List what AirGap masks in a workspace: file, line, placeholder and the real value.

    python3 -B integrations/findings.py [WORKSPACE] [--mellum]

Runs the same masking as the Air agent (same skipped folders, same gateway) and prints every masked value
where it occurs. The output contains the REAL secrets: do not run it on a shared screen.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from runtime import ROOT  # noqa: E402
from shadow import ShadowWorkspace, decode, scan  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("workspace", nargs="?", type=Path, default=ROOT, help="Folder to scan (default: this repo).")
    parser.add_argument("--mellum", action="store_true", help="Let Mellum2 judge unclear values (needs MELLUM_KEY).")
    args = parser.parse_args()

    ws = ShadowWorkspace(args.workspace, mellum=args.mellum)
    try:
        stats = ws.start()
        files, _ = scan(ws.path)
        rows = []
        for rel in sorted(files):
            for number, line in enumerate(decode(files[rel]).splitlines(), 1):
                for surrogate, raw in ws.mapping.items():
                    if surrogate in line:
                        rows.append((rel, number, surrogate, raw))
        for rel, number, surrogate, raw in rows:
            print(f"{rel}:{number}\t{raw!r}\t-> {surrogate!r}")
        print(f"\n{stats.values} distinct values masked in {stats.masked_files} of {stats.files} files "
              f"({'Mellum2 judged' if args.mellum else 'local rules only'}).", file=sys.stderr)
    finally:
        ws.close()


if __name__ == "__main__":
    main()
