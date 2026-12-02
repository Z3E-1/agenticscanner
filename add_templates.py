#!/usr/bin/env python3
"""Repair duplicate template declarations without executing source or templates.

The template module is the source of truth. Earlier canonical definitions are
retained when an accidental append introduced duplicate IDs. By default this
command only checks; pass --write to apply the repair atomically.
"""

from __future__ import annotations

import argparse
import ast
import os
from pathlib import Path
import tempfile

from verify_templates import DEFAULT_SOURCE, _template_dict


def deduplicate_templates(source: str) -> tuple[str, list[str]]:
    """Keep the first definition of each ID and preserve all other source text."""
    tree = ast.parse(source)
    mapping = _template_dict(tree)
    if mapping is None:
        raise ValueError("Expected one literal EXPLOIT_TEMPLATES assignment")
    # AST columns are UTF-8 byte offsets, including for non-ASCII source.
    lines = source.encode("utf-8").splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    data = source.encode("utf-8")
    seen: set[str] = set()
    removed: list[str] = []
    ranges: list[tuple[int, int]] = []
    for key, value in zip(mapping.keys, mapping.values):
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
            raise ValueError("Template IDs must be literal strings (no unpacking)")
        if key.value in seen:
            if value.end_lineno is None or value.end_col_offset is None:
                raise ValueError("Missing source location for duplicate template")
            start = offsets[key.lineno - 1] + key.col_offset
            end = offsets[value.end_lineno - 1] + value.end_col_offset
            # Consume the entry separator, but never the enclosing dictionary.
            while end < len(data) and data[end:end + 1] in (b" ", b"\t"):
                end += 1
            if data[end:end + 1] == b",":
                end += 1
            ranges.append((start, end))
            removed.append(key.value)
        seen.add(key.value)
    for start, end in reversed(ranges):
        data = data[:start] + data[end:]
    result = data.decode("utf-8")
    compile(result, "<repaired templates>", "exec")
    return result, removed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--write", action="store_true", help="apply duplicate removal")
    args = parser.parse_args(argv)
    path = args.source.resolve()
    try:
        original = path.read_bytes()
        repaired, removed = deduplicate_templates(original.decode("utf-8"))
        if not removed:
            print("No duplicate template IDs; source unchanged.")
            return 0
        print("Duplicate IDs (keeping first definition): " + ", ".join(removed))
        if not args.write:
            print("No changes written. Pass --write to repair.")
            return 1
        # Refuse to overwrite concurrent edits made after reading the source.
        if path.read_bytes() != original:
            raise ValueError("Source changed during repair; retry")
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(repaired.encode("utf-8"))
            os.replace(temporary, path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        print("Repaired duplicate declarations; remaining source preserved.")
        return 0
    except (OSError, UnicodeError, SyntaxError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
