#!/usr/bin/env python3
# ---
# relationships:
#   validates: Taskfile
# ---
"""Validate the commit header passed by Lefthook."""

import pathlib
import re
import sys


def main():
    if len(sys.argv) != 2:
        print("usage: task lint:commit-msg -- MESSAGE_FILE", file=sys.stderr)
        return 1

    lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
    header = lines[0] if lines else ""
    # Git generates these headers when merging, reverting, or preparing autosquash.
    if re.fullmatch(r'(?:Merge \S.*|(?:Revert|Reapply) "\S.*"|(?:fixup|squash|amend)! \S.*)', header):
        return 0
    if re.fullmatch(r"[a-z][a-z0-9-]*(?:\([^()]+\))?!?: \S.*", header):
        return 0

    print("Use a Conventional Commit header, e.g. fix(agent): retry enrollment", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
