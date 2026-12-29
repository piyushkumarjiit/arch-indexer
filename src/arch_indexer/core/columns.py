"""UTF-8 byte-offset to Python str index helper."""

from __future__ import annotations


def _utf8_column_index(line: str, column: int) -> int:
    """Convert a UTF-8 code-unit offset (Python AST / tree-sitter) to a str index."""
    if column <= 0:
        return 0
    if line.isascii():
        return min(column, len(line))
    seen = 0
    for index, char in enumerate(line):
        if seen >= column:
            return index
        seen += len(char.encode("utf-8", "surrogatepass"))
    return len(line)
