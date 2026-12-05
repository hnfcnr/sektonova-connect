"""Export the publishable part of this repo (AGPL source publication, D-026) and check it for private data.

The private repo keeps internal notes (context/, CLAUDE.md, .claude/) and its git history, which mention
customers, venues, IDs and hand tests. The public repo is a fresh repository made from this export, so
neither the excluded files nor the history are published.

    python scripts/public_export.py --check          list problems, exit 1 if any
    python scripts/public_export.py --out <empty dir> copy the publishable files there (only when clean)

Private patterns (one regex per line, '#' comments) live in context/private-patterns.txt, which is itself
never exported. Making the public repo is a separate step that needs the user's explicit go.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# docs/arastirma/: internal legal analysis that names customers and our own compliance gaps (D-039).
EXCLUDED_PREFIXES = ("context/", ".claude/", "docs/arastirma/")
EXCLUDED_FILES = {"CLAUDE.md"}
PATTERNS_FILE = ROOT / "context" / "private-patterns.txt"


def tracked_files(root: Path = ROOT) -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def publishable(files: list[str]) -> list[str]:
    return [f for f in files if f not in EXCLUDED_FILES and not f.startswith(EXCLUDED_PREFIXES)]


def load_patterns(path: Path = PATTERNS_FILE) -> list[re.Pattern]:
    if not path.is_file():
        raise SystemExit(f"missing {path}: list the private patterns first")
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()]
    pats = [re.compile(ln) for ln in lines if ln and not ln.startswith("#")]
    if not pats:
        raise SystemExit(f"{path} has no patterns")
    return pats


def problems(files: list[str], patterns: list[re.Pattern], root: Path = ROOT) -> list[str]:
    found = []
    for rel in files:
        data = (root / rel).read_bytes()
        if b"\0" in data[:8192]:
            continue  # binary (icons): no text to leak
        text = data.decode("utf-8", errors="replace")
        for n, line in enumerate(text.splitlines(), 1):
            for pat in patterns:
                if pat.search(line):
                    found.append(f"{rel}:{n}: matches {pat.pattern!r}")
    return found


def export(files: list[str], out: Path, root: Path = ROOT) -> None:
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} is not empty")
    for rel in files:
        dest = out / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / rel, dest)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--out", type=Path)
    a = p.parse_args(argv)
    files = publishable(tracked_files())
    found = problems(files, load_patterns())
    for line in found:
        print(line)
    if found:
        print(f"{len(found)} private-data match(es); fix them before publishing", file=sys.stderr)
        return 1
    if a.out:
        export(files, a.out.resolve())
        print(f"exported {len(files)} file(s) to {a.out}")
    else:
        print(f"clean: {len(files)} publishable file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
