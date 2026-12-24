#!/usr/bin/env python3
"""Make a local rule from the API wordlist in an ARTEX checkout you have.

    python3 tools/import_artex_wordlist.py /path/to/ARTEX

The built-in rule AX-1006 knows ten of the paths. This writes a rule with all
of them to rules/local/, which git ignores: the wordlist is AGPL-3.0, so it is
not shipped here. Nothing in the ARTEX folder is run or changed.
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORDLIST = "skills/api-recon/wordlists/api.txt"


def read_paths(text):
    """Return the distinct paths in a wordlist, each with a leading slash."""
    paths = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            path = "/" + line.lstrip("/")
            if path not in paths:
                paths.append(path)
    return paths


def make_rule(paths, distinct):
    """Return a rule file. JSON strings are also valid YAML."""
    values = "\n".join(f"          - {json.dumps(p)}" for p in paths)
    return f"""# Made by tools/import_artex_wordlist.py. Keep local: the paths come from ARTEX.
rules:
  - id: LOCAL-1006
    title: ARTEX API wordlist
    description: One client requested many paths from the full ARTEX API wordlist.
    tier: 1
    attribution: artex-likely
    score: 80
    severity: medium
    confidence: medium
    attack: [{{technique: T1595.003, name: Wordlist Scanning, tactic: TA0043, tactic_name: Reconnaissance}}]
    match:
      - field: path
        op: equals
        values:
{values}
    aggregate: {{distinct_paths: {distinct}, window: 10m}}
    evidence: {WORDLIST}
    basis: source
    false_positives: Another scanner whose wordlist overlaps. Raise distinct_paths if that happens.
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("artex", type=Path, help="folder of the ARTEX checkout")
    parser.add_argument("--out", type=Path, default=ROOT / "rules/local/artex-wordlist.yaml", help="file to write")
    parser.add_argument("--distinct", type=int, help="different paths needed to match (default: a third of the list)")
    args = parser.parse_args()
    source = args.artex / WORDLIST
    if not source.is_file():
        sys.exit(f"no wordlist at {source}")
    paths = read_paths(source.read_text(encoding="utf-8"))
    distinct = args.distinct or len(paths) // 3
    if not 2 <= distinct <= len(paths):
        sys.exit(f"cannot ask for {distinct} different paths from a list of {len(paths)}")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(make_rule(paths, distinct), encoding="utf-8")
    print(f"Wrote {len(paths)} paths to {args.out}.")
    print("To use it, set detection.rules_dir in your config to that file's folder.")


if __name__ == "__main__":
    main()
