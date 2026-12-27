from __future__ import annotations

import ast
import bisect
import functools
import hashlib
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

from arch_indexer.core.ast_roles import (
    RefRole,
    classify_ast_roles,
    classify_python_call_qualifiers,
)
from arch_indexer.core.columns import _utf8_column_index
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.plugin_types import (
    IndexingTier,
    IndexResult,
    IndexUnit,
    ecosystem_for_language,
)
from arch_indexer.core.scip_pb2 import (
    UTF8,
    UTF16,
    Document,
    Metadata,
    Occurrence,
    SymbolInformation,
    SymbolRole,
    SyntaxKind,
    UTF8CodeUnitOffsetFromLineStart,
    UTF16CodeUnitOffsetFromLineStart,
    UTF32CodeUnitOffsetFromLineStart,
)
from arch_indexer.plugins.base import FallbackSignal
from arch_indexer.plugins.scip_routes import enrich_scip_entrypoints

_DESC_PATTERN = re.compile(
    r"(?P<name>`(?:[^`]|``)+`|[^/\\#.:!()[\]]+)(?P<suffix>/|#|\.|:|!|\([^)]*\)\.)"
    r"|\((?P<param>`(?:[^`]|``)+`|[^)]+)\)"
    r"|\[(?P<tparam>`(?:[^`]|``)+`|[^\]]+)\]"
)

SCIP_KIND_MAP: dict[int, str] = {
    SymbolInformation.Kind.Class: "class",
    SymbolInformation.Kind.Struct: "class",
    SymbolInformation.Kind.Interface: "interface",
    SymbolInformation.Kind.Enum: "enum",
    SymbolInformation.Kind.Function: "function",
    SymbolInformation.Kind.Method: "method",
    SymbolInformation.Kind.MethodSpecification: "method",
    SymbolInformation.Kind.AbstractMethod: "method",
    SymbolInformation.Kind.StaticMethod: "method",
    SymbolInformation.Kind.Constructor: "method",
    SymbolInformation.Kind.PureVirtualMethod: "method",
    SymbolInformation.Kind.Variable: "variable",
    SymbolInformation.Kind.Field: "variable",
    SymbolInformation.Kind.Constant: "variable",
    SymbolInformation.Kind.Property: "variable",
    SymbolInformation.Kind.StaticVariable: "variable",
    SymbolInformation.Kind.StaticField: "variable",
    SymbolInformation.Kind.Module: "module",
    SymbolInformation.Kind.Namespace: "module",
    SymbolInformation.Kind.Package: "module",
}


def scip_output_path(
    scip_tmp_dir: Path | str | None,
    unit: IndexUnit,
    cache_dir: Path,
) -> Path:
    """Build a flat, collision-free temporary .scip output path inside scip_tmp_dir."""
    if scip_tmp_dir is None:
        tmp_dir = RepoCachePaths.from_repo(unit.root_dir, cache_dir_override=cache_dir).scip_tmp_dir
    else:
        tmp_dir = Path(scip_tmp_dir)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    safe_id = re.sub(r"[^A-Za-z0-9._-]+", "_", unit.unit_id).strip("._-") or "unit"
    digest = hashlib.sha256(unit.unit_id.encode("utf-8")).hexdigest()[:8]
    return tmp_dir / f"{safe_id}_{digest}.scip"


def _unescape_ident(raw: str) -> str:
    if len(raw) >= 2 and raw.startswith("`") and raw.endswith("`"):
        return raw[1:-1].replace("``", "`")
    return raw


def _extract_descriptor_string(symbol_str: str) -> str:
    pos = 0
    size = len(symbol_str)
    fields_read = 0
    while pos < size and fields_read < 4:
        if symbol_str[pos] == " ":
            if pos + 1 < size and symbol_str[pos + 1] == " ":
                pos += 2
                continue
            fields_read += 1
        pos += 1
    if fields_read == 4:
        return symbol_str[pos:]
    return symbol_str.rsplit(" ", 1)[-1]


_RUST_IMPL_DESC = re.compile(
    r"impl#\[((?:`(?:[^`]|``)+`|[^\]])+)\](?:\[(?:`(?:[^`]|``)+`|[^\]])+\])?"
)
_RUST_TRAIT_IN_TYPE = re.compile(r"(#)(?:`(?:[^`]|``)+`|[^/\\#.:!()[\]]+)#")
_RUST_ANALYZER_VERSION = re.compile(r"^\s*(\d+)\.(\d+)")


def _rust_analyzer_reverses_modules(version: str) -> bool:
    """rust-analyzer before 1.86 emits an item's parent-module chain innermost-first."""
    m = _RUST_ANALYZER_VERSION.match(version or "")
    return bool(m) and (int(m.group(1)), int(m.group(2))) < (1, 86)


def _rust_normalize_descriptors(desc: str, reversed_modules: bool) -> str:
    """Rewrite rust-analyzer descriptors into the ``mod/.../Type#method().`` shape."""
    if desc.startswith("crate/"):
        desc = desc[len("crate/") :]
    # Inherent/trait impl blocks (``impl#[Type][Trait]m().``) name methods under the type.
    desc = _RUST_IMPL_DESC.sub(lambda m: f"{m.group(1)}#", desc)
    # rust-analyzer < 1.86 spells trait-impl methods ``Type#Trait#m().``.
    desc = _RUST_TRAIT_IN_TYPE.sub(r"\1", desc)
    if not reversed_modules:
        return desc
    modules: list[str] = []
    pos = 0
    while (m := _DESC_PATTERN.match(desc, pos)) and m.group("suffix") == "/":
        modules.append(m.group(0))
        pos = m.end()
    rest = desc[pos:]
    if not rest and modules:
        # A module symbol: its own name stays last, only the parent chain is reversed.
        return "".join(modules[-2::-1]) + modules[-1]
    return "".join(reversed(modules)) + rest


def _rust_crate_qualified_symbol(symbol_str: str, reversed_modules: bool = False) -> str:
    """Prefix a crate-relative rust-analyzer symbol with its crate ident.

    rust-analyzer descriptors are relative to the crate root (``util/helper().``),
    while module names are crate-qualified (``demo.util.helper``).
    """
    if not symbol_str or symbol_str.startswith("local "):
        return symbol_str
    fields: list[str] = []
    start = pos = 0
    while pos < len(symbol_str) and len(fields) < 4:
        if symbol_str[pos] == " ":
            if pos + 1 < len(symbol_str) and symbol_str[pos + 1] == " ":
                pos += 2
                continue
            fields.append(symbol_str[start:pos].replace("  ", " "))
            start = pos + 1
        pos += 1
    if len(fields) < 4 or fields[2] in ("", "."):
        return symbol_str
    crate_ident = fields[2].replace("-", "_")
    desc = _rust_normalize_descriptors(symbol_str[start:], reversed_modules)
    return f"{symbol_str[:start]}{crate_ident}/{desc}"


def _qualify_rust_symbols(msg: Any, reversed_modules: bool = False) -> None:
    def qualify(sym: str) -> str:
        return _rust_crate_qualified_symbol(sym, reversed_modules)

    infos = [msg] if isinstance(msg, SymbolInformation) else list(msg.symbols)
    if isinstance(msg, Document):
        for occ in msg.occurrences:
            occ.symbol = qualify(occ.symbol)
    for info in infos:
        info.symbol = qualify(info.symbol)
        info.enclosing_symbol = qualify(info.enclosing_symbol)
        for rel in info.relationships:
            rel.symbol = qualify(rel.symbol)


def parse_scip_descriptors(desc_str: str) -> list[tuple[str, str]]:
    """Parse SCIP descriptor string into a list of (name, suffix) tuples."""
    descriptors: list[tuple[str, str]] = []
    pos = 0
    while pos < len(desc_str):
        m = _DESC_PATTERN.match(desc_str, pos)
        if not m:
            break
        if m.group("name") is not None:
            name = _unescape_ident(m.group("name"))
            suffix = m.group("suffix")
        elif m.group("param") is not None:
            name = _unescape_ident(m.group("param"))
            suffix = "()"
        else:
            name = _unescape_ident(m.group("tparam"))
            suffix = "[]"
        descriptors.append((name, suffix))
        pos = m.end()
    return descriptors


@functools.lru_cache(maxsize=65536)
def parse_scip_symbol(symbol_str: str) -> tuple[str, str, str, str]:
    """Parse SCIP symbol string into (simple_name, fqname, kind, last_suffix)."""
    if not symbol_str:
        return "", "", "", ""
    if symbol_str.startswith("local "):
        local_id = symbol_str[6:]
        return f"local {local_id}", f"local {local_id}", "variable", ""

    desc_str = _extract_descriptor_string(symbol_str)
    descs = parse_scip_descriptors(desc_str)
    names = [d[0] for d in descs]
    if len(names) >= 2 and names[-1] == "<init>":
        names[-1] = names[-2]
    simple_name = names[-1] if names else ""
    fqname = ".".join(names)
    last_suffix = descs[-1][1] if descs else ""

    if last_suffix.endswith(")."):
        parent_suffix = descs[-2][1] if len(descs) >= 2 else ""
        kind = "method" if parent_suffix == "#" else "function"
    elif last_suffix == "#":
        kind = "class"
    elif last_suffix in ("/", ":"):
        kind = "module"
    else:
        kind = "variable"

    return simple_name, fqname, kind, last_suffix


_STRING_LITERAL = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`(?:[^`\\]|\\.)*`")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/")
_LINE_COMMENT = {
    "python": "#",
    "java": "//",
    "typescript": "//",
    "go": "//",
    "csharp": "//",
    "rust": "//",
}


def _code_only(stripped: str, language: str) -> str:
    code = _BLOCK_COMMENT.sub("", _STRING_LITERAL.sub("", stripped))
    comment = _LINE_COMMENT.get(language)
    if comment:
        code = code.split(comment, 1)[0]
    return code


def _starts_import(stripped: str, language: str) -> bool:
    if language == "python":
        if re.match(r"import\b", stripped):
            return True
        if not stripped.startswith("from "):
            return False
        return re.search(r"\bimport\b", stripped) is not None or stripped.rstrip().endswith("\\")
    if language == "typescript":
        return re.match(r"import(?![\w.(])", stripped) is not None
    if language in ("java", "go"):
        return re.match(r"import\b", stripped) is not None
    if language == "csharp":
        return (
            re.match(
                r"(?:global\s+)?using\s+(?:static\s+[A-Za-z_]\w*|[A-Za-z_]\w*\s*=|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*(?:;|$))",
                stripped,
            )
            is not None
        )
    if language == "rust":
        return re.match(r"(?:pub(?:\s*\([^)]*\))?\s+)?use\b", stripped) is not None
    return False


_STATEMENT_KEY = tuple[int, int]  # (1-based start line, 0-based start column)


class _ImportInfo(NamedTuple):
    spans: list[tuple[int, int, int, int]]
    texts: dict[_STATEMENT_KEY, str]

    def statement_at(self, line: int, col: int) -> _STATEMENT_KEY | None:
        """Return the key of the import statement covering a source position."""
        for start_line, start_col, end_line, end_col in self.spans:
            if (start_line, start_col) <= (line, col) < (end_line, end_col):
                return (start_line, start_col)
        return None


def _masked_source_lines(file_lines: list[str], language: str) -> list[str]:
    """Blank out comments and string contents while preserving every column.

    Positions in the masked lines keep their original character offsets, so the
    normalized SCIP ranges and str-index positions still line up, but prose inside
    a docstring or a comment can never look like an import statement.
    """
    masked: list[str] = []
    quote = ""
    in_block_comment = False
    for raw in file_lines:
        out = [" "] * len(raw)
        index = 0
        while index < len(raw):
            char = raw[index]
            if in_block_comment:
                if raw.startswith("*/", index):
                    in_block_comment = False
                    index += 2
                else:
                    index += 1
                continue
            if quote:
                if len(quote) == 1 and char == "\\":
                    index += 2
                    continue
                if raw.startswith(quote, index):
                    index += len(quote)
                    quote = ""
                    continue
                index += 1
                continue
            if language != "python" and raw.startswith("//", index):
                break
            if language != "python" and raw.startswith("/*", index):
                in_block_comment = True
                index += 2
                continue
            if language == "python" and char == "#":
                break
            if char in "'\"":
                if raw.startswith(char * 3, index):
                    quote = char * 3
                    index += 3
                else:
                    quote = char
                    index += 1
                continue
            if language in ("typescript", "go") and char == "`":
                quote = "`"
                index += 1
                continue
            out[index] = char
            index += 1
        if (
            quote
            and len(quote) == 1
            and not (language in ("typescript", "go") and quote == "`")
            and not raw.rstrip().endswith("\\")
        ):
            # Only triple-quoted strings, TS template literals and explicitly
            # backslash-continued Python strings continue past a line.
            quote = ""
        masked.append("".join(out))
    return masked


def _scip_column_index(line: str, column: int, encoding: int) -> int:
    """Convert a SCIP column in the document's position encoding to a str index."""
    if column <= 0:
        return 0
    if encoding == UTF32CodeUnitOffsetFromLineStart:
        return min(column, len(line))
    if encoding == UTF16CodeUnitOffsetFromLineStart:
        seen = 0
        for index, char in enumerate(line):
            if seen >= column:
                return index
            seen += 2 if ord(char) > 0xFFFF else 1
        return len(line)
    return _utf8_column_index(line, column)


def _document_position_encoding(doc: Document, metadata_encoding: int) -> int:
    """Resolve the column unit a document's SCIP ranges are expressed in."""
    if doc.position_encoding:
        return doc.position_encoding
    if metadata_encoding == UTF16:
        return UTF16CodeUnitOffsetFromLineStart
    if metadata_encoding == UTF8:
        return UTF8CodeUnitOffsetFromLineStart
    return UTF8CodeUnitOffsetFromLineStart


def _normalize_occurrence_columns(doc: Document, file_lines: list[str], encoding: int) -> None:
    """Rewrite SCIP column offsets to Python str indices for the document's source."""
    if not file_lines or encoding == UTF32CodeUnitOffsetFromLineStart:
        return

    def to_index(line_0: int, column: int) -> int:
        if 0 <= line_0 < len(file_lines):
            return _scip_column_index(file_lines[line_0], column, encoding)
        return column

    for occ in doc.occurrences:
        if len(occ.range) >= 4:
            occ.range[1] = to_index(occ.range[0], occ.range[1])
            occ.range[3] = to_index(occ.range[2], occ.range[3])
        elif len(occ.range) == 3:
            occ.range[1] = to_index(occ.range[0], occ.range[1])
            occ.range[2] = to_index(occ.range[0], occ.range[2])
        if len(occ.enclosing_range) >= 4:
            occ.enclosing_range[1] = to_index(occ.enclosing_range[0], occ.enclosing_range[1])
            occ.enclosing_range[3] = to_index(occ.enclosing_range[2], occ.enclosing_range[3])
        elif len(occ.enclosing_range) == 3:
            occ.enclosing_range[1] = to_index(occ.enclosing_range[0], occ.enclosing_range[1])
            occ.enclosing_range[2] = to_index(occ.enclosing_range[0], occ.enclosing_range[2])
        if occ.HasField("single_line_range"):
            single = occ.single_line_range
            single.start_character = to_index(single.line, single.start_character)
            single.end_character = to_index(single.line, single.end_character)
        if occ.HasField("multi_line_range"):
            multi = occ.multi_line_range
            multi.start_character = to_index(multi.start_line, multi.start_character)
            multi.end_character = to_index(multi.end_line, multi.end_character)
        if occ.HasField("single_line_enclosing_range"):
            single = occ.single_line_enclosing_range
            single.start_character = to_index(single.line, single.start_character)
            single.end_character = to_index(single.line, single.end_character)
        if occ.HasField("multi_line_enclosing_range"):
            multi = occ.multi_line_enclosing_range
            multi.start_character = to_index(multi.start_line, multi.start_character)
            multi.end_character = to_index(multi.end_line, multi.end_character)


def _source_line(file_lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(file_lines):
        return file_lines[line_no - 1]
    return ""


def _import_span_text(
    file_lines: list[str], start_line: int, start_col: int, end_line: int, end_col: int
) -> str:
    parts: list[str] = []
    for line_no in range(start_line, end_line + 1):
        if not (1 <= line_no <= len(file_lines)):
            continue
        line = file_lines[line_no - 1]
        col_start = start_col if line_no == start_line else 0
        col_end = end_col if line_no == end_line else len(line)
        parts.append(_code_only(line[col_start:col_end].strip(), "python"))
    return " ".join(parts).replace("\\", " ")


def _python_import_info(file_lines: list[str]) -> _ImportInfo | None:
    try:
        tree = ast.parse("\n".join(file_lines))
    except (SyntaxError, ValueError, RecursionError):
        return None
    spans: list[tuple[int, int, int, int]] = []
    texts: dict[_STATEMENT_KEY, str] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        start_line = node.lineno
        end_line = node.end_lineno or start_line
        # ast columns are UTF-8 byte offsets; keep every span in str indices.
        start_col = _utf8_column_index(_source_line(file_lines, start_line), node.col_offset)
        end_line_text = _source_line(file_lines, end_line)
        end_col = node.end_col_offset
        if end_col is None:
            end_col = len(end_line_text)
        else:
            end_col = _utf8_column_index(end_line_text, end_col)
        spans.append((start_line, start_col, end_line, end_col))
        texts[(start_line, start_col)] = _import_span_text(
            file_lines, start_line, start_col, end_line, end_col
        )
    return _ImportInfo(spans, texts)


def _statement_end(
    masked: list[str], language: str, line_index: int, col: int
) -> tuple[int, int, int, int]:
    """Return (end_line, end_col, next_line_index, next_col) for one statement."""
    depth = 0
    index = line_index
    position = col
    while index < len(masked):
        line = masked[index]
        while position < len(line):
            char = line[position]
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth = max(depth - 1, 0)
            elif char == ";" and depth == 0:
                return index + 1, position + 1, index, position + 1
            position += 1
        if depth > 0:
            index += 1
            position = 0
            continue
        if language == "python" and line.rstrip().endswith("\\"):
            index += 1
            position = 0
            continue
        return index + 1, len(line), index + 1, 0
    last = masked[-1] if masked else ""
    return max(len(masked), 1), len(last), len(masked), 0


def _heuristic_import_spans(
    file_lines: list[str], language: str
) -> list[tuple[int, int, int, int]]:
    """Find one span per import statement, including several statements on one line."""
    masked = _masked_source_lines(file_lines, language)
    spans: list[tuple[int, int, int, int]] = []
    index = 0
    position = 0
    while index < len(masked):
        line = masked[index]
        while position < len(line) and line[position].isspace():
            position += 1
        if position >= len(line):
            index += 1
            position = 0
            continue
        start_line, start_col = index + 1, position
        end_line, end_col, index, position = _statement_end(masked, language, index, position)
        if _starts_import(line[start_col:].strip(), language):
            spans.append((start_line, start_col, end_line, end_col))
    return spans


def _import_info(file_lines: list[str], language: str) -> _ImportInfo:
    if language == "python":
        info = _python_import_info(file_lines)
        if info is not None:
            return info
    return _ImportInfo(_heuristic_import_spans(file_lines, language), {})


def _in_import_span(start_line: int, col: int, spans: list[tuple[int, int, int, int]]) -> bool:
    for span_start_line, span_start_col, span_end_line, span_end_col in spans:
        if (
            (span_start_line, span_start_col)
            <= (start_line, col)
            < (
                span_end_line,
                span_end_col,
            )
        ):
            return True
    return False


def _occ_source_text(file_lines: list[str], occ: Occurrence) -> str:
    ranges = occ.range
    if len(ranges) >= 4:
        start_line, start_col, end_line, end_col = (
            ranges[0] + 1,
            ranges[1],
            ranges[2] + 1,
            ranges[3],
        )
    elif len(ranges) == 3:
        start_line, start_col, end_line, end_col = (
            ranges[0] + 1,
            ranges[1],
            ranges[0] + 1,
            ranges[2],
        )
    else:
        return ""
    if not (1 <= start_line <= len(file_lines) and 1 <= end_line <= len(file_lines)):
        return ""
    if start_line == end_line:
        return file_lines[start_line - 1][start_col:end_col].strip()
    parts = [file_lines[start_line - 1][start_col:], *file_lines[start_line : end_line - 1]]
    parts.append(file_lines[end_line - 1][:end_col])
    return "\n".join(parts).strip()


def _attribute_chain(file_lines: list[str], occ: Occurrence) -> str:
    ranges = occ.range
    if len(ranges) >= 4:
        end_line_0, end_col = ranges[2], ranges[3]
    elif len(ranges) == 3:
        end_line_0, end_col = ranges[0], ranges[2]
    else:
        return ""
    if not (0 <= end_line_0 < len(file_lines)):
        return ""
    match = re.match(r"(?:\.[A-Za-z_]\w*)+", file_lines[end_line_0][end_col:])
    return match.group(0) if match else ""


_TS_IMPORT_SPECIFIER = re.compile(
    r"""(?:\bfrom\s*|^\s*import\s*|\brequire\s*\(\s*)["']([^"'\n]+)["']"""
)


def _typescript_external_imports(
    file_lines: list[str],
    spans: list[tuple[int, int, int, int]],
    resolved_spans: set[tuple[int, int, int, int]] | None = None,
) -> list[tuple[int, str]]:
    """Module specifiers of TypeScript import statements that resolve outside the repo.

    scip-typescript emits no occurrence for an unresolved package import when the
    package is absent from ``node_modules``, so the import statement itself is the
    only evidence that the code depends on that package. An import statement that
    SCIP did resolve to a repo symbol is not external, even when its specifier is
    a bare name resolved through tsconfig ``baseUrl``/``paths``.
    """
    imports: list[tuple[int, str]] = []
    for start_line, start_col, end_line, end_col in spans:
        if resolved_spans and (start_line, start_col, end_line, end_col) in resolved_spans:
            continue
        parts: list[str] = []
        for line_no in range(start_line, end_line + 1):
            line = _source_line(file_lines, line_no)
            col_start = start_col if line_no == start_line else 0
            col_end = end_col if line_no == end_line else len(line)
            parts.append(line[col_start:col_end])
        match = _TS_IMPORT_SPECIFIER.search("\n".join(parts))
        if match is None:
            continue
        module = match.group(1)
        if module.startswith((".", "/", "\\")):
            continue
        imports.append((start_line, module))
    return imports


def _import_statement_text(
    file_lines: list[str], info: _ImportInfo, statement: _STATEMENT_KEY
) -> str:
    if statement in info.texts:
        return info.texts[statement]
    for start_line, start_col, end_line, end_col in info.spans:
        if (start_line, start_col) == statement:
            return _import_span_text(file_lines, start_line, start_col, end_line, end_col)
    return ""


def _split_import_names(raw: str) -> list[tuple[str, str]]:
    names: list[tuple[str, str]] = []
    for part in raw.replace("(", " ").replace(")", " ").split(","):
        match = re.match(r"^\s*([.\w]+)(?:\s+as\s+([A-Za-z_]\w*))?\s*$", part)
        if match:
            names.append((match.group(1), match.group(2) or ""))
    return names


def _resolve_relative_module(module_token: str, current_module: str, rel_path: str) -> str:
    level = len(module_token) - len(module_token.lstrip("."))
    remainder = module_token[level:]
    base_parts = current_module.split(".") if current_module else []
    if not rel_path.endswith("__init__.py") and base_parts:
        base_parts = base_parts[:-1]
    for _ in range(max(level - 1, 0)):
        if base_parts:
            base_parts = base_parts[:-1]
    if remainder:
        base_parts.append(remainder)
    return ".".join(base_parts)


def _match_statement_module(token: str, modules: list[str]) -> str:
    token_parts = token.split(".")
    matched = ""
    for module in modules:
        parts = module.split(".")
        if (
            len(parts) >= len(token_parts)
            and parts[-len(token_parts) :] == token_parts
            and len(module) > len(matched)
        ):
            matched = module
    return matched


def _bound_module_name(source_name: str, target_module: str) -> str:
    source_parts = source_name.split(".")
    target_parts = target_module.split(".")
    if (
        len(target_parts) >= len(source_parts)
        and target_parts[-len(source_parts) :] == source_parts
    ):
        return ".".join([*target_parts[: -len(source_parts)], source_parts[0]])
    return source_parts[0]


def _relative_import_module(
    file_lines: list[str],
    info: _ImportInfo,
    start_line: int,
    col: int,
    module: str,
    rel_path: str,
    fqname: str,
    last_suffix: str,
) -> str:
    """Qualify a module occurrence from a Python relative import statement."""
    if last_suffix not in ("/", ":"):
        return ""
    statement = info.statement_at(start_line, col)
    if statement is None:
        return ""
    text = _import_statement_text(file_lines, info, statement)
    match = re.match(r"from\s+(\.[.\w]*)\s+import\b", text)
    if not match:
        return ""
    token = match.group(1)
    level = len(token) - len(token.lstrip("."))
    base = _resolve_relative_module("." * level, module, rel_path)
    return ".".join(part for part in (base, fqname) if part)


def _relative_module_bindings(
    doc: Document,
    file_lines: list[str],
    info: _ImportInfo,
    module: str,
    rel_path: str,
) -> dict[str, str]:
    """Map names bound to modules by Python relative imports to stored module fqnames."""
    imported_names: dict[_STATEMENT_KEY, dict[str, str]] = {}
    bindings: dict[str, str] = {}
    for occ in doc.occurrences:
        if not occ.symbol or occ.symbol.startswith("local "):
            continue
        if occ.symbol_roles & SymbolRole.Definition:
            continue
        start_line, col, _ = _get_occ_range(occ)
        if not _in_import_span(start_line, col, info.spans):
            continue
        statement = info.statement_at(start_line, col)
        if statement is None:
            continue
        _, fqname, _, suffix = parse_scip_symbol(occ.symbol)
        if suffix not in ("/", ":"):
            continue
        qualified = _relative_import_module(
            file_lines, info, start_line, col, module, rel_path, fqname, suffix
        )
        if not qualified:
            continue
        if statement not in imported_names:
            text = _import_statement_text(file_lines, info, statement)
            match = re.match(r"from\s+\.[.\w]*\s+import\s+(.*)", text)
            names = _split_import_names(match.group(1)) if match else []
            imported_names[statement] = {
                name: alias for name, alias in names if name and not name.startswith(".")
            }
        target = _module_fqname(qualified, suffix)
        source = _occ_source_text(file_lines, occ).strip().lstrip(".")
        if source not in imported_names[statement]:
            continue
        bindings[source] = target
        alias = imported_names[statement][source]
        if alias:
            bindings[alias] = target
    return bindings


def _preceding_statement_module(
    modules: list[tuple[int, int, str]], start_line: int, col: int
) -> str:
    best: tuple[int, int, str] | None = None
    for line_no, module_col, module in modules:
        if (line_no, module_col) <= (start_line, col) and (
            best is None or (line_no, module_col) >= (best[0], best[1])
        ):
            best = (line_no, module_col, module)
    return best[2] if best else ""


def _local_import_aliases(
    doc: Document,
    file_lines: list[str],
    info: _ImportInfo,
    module: str,
) -> dict[str, str]:
    """Map document-local import bindings to the imported symbol or module."""
    modules_by_statement: dict[_STATEMENT_KEY, list[tuple[int, int, str]]] = {}
    locals_by_statement: dict[_STATEMENT_KEY, list[Occurrence]] = {}
    for occ in doc.occurrences:
        if not occ.symbol:
            continue
        start_line, col, _ = _get_occ_range(occ)
        if not _in_import_span(start_line, col, info.spans):
            continue
        statement = info.statement_at(start_line, col)
        if statement is None:
            continue
        if occ.symbol.startswith("local "):
            locals_by_statement.setdefault(statement, []).append(occ)
            continue
        if occ.symbol_roles & SymbolRole.Definition:
            continue
        _, fqname, _, suffix = parse_scip_symbol(occ.symbol)
        if suffix in ("/", ":"):
            imported_module = _module_fqname(fqname, suffix)
            if imported_module:
                modules_by_statement.setdefault(statement, []).append(
                    (start_line, col, imported_module)
                )

    aliases: dict[str, str] = {}
    for statement, occurrences in locals_by_statement.items():
        text = _import_statement_text(file_lines, info, statement)
        modules = sorted(modules_by_statement.get(statement, []))
        statement_modules = [imported_module for _, _, imported_module in modules]
        from_match = re.match(r"from\s+([.\w]+)\s+import\s+(.*)", text)
        if from_match:
            module_token = from_match.group(1)
            if module_token.startswith("."):
                base = _resolve_relative_module(module_token, module, doc.relative_path)
            else:
                base = _match_statement_module(module_token, statement_modules) or module_token
            bindings: dict[str, str] = {}
            for name, alias in _split_import_names(from_match.group(2)):
                combined = f"{module_token}.{name}"
                target = (
                    _match_statement_module(combined, statement_modules)
                    if not module_token.startswith(".")
                    else ""
                ) or (f"{base}.{name}" if base else name)
                bindings[alias or name] = target
                bindings.setdefault(name, target)

            for occ in occurrences:
                raw = _occ_source_text(file_lines, occ)
                binding = raw.split(" as ")[-1].strip() if " as " in raw else raw
                target = bindings.get(binding)
                if target is None and binding:
                    target = bindings.get(binding.split(".", 1)[0])
                if target:
                    aliases[occ.symbol] = target
            continue

        import_match = re.match(r"import\s+(.*)", text)
        if not import_match:
            continue
        bindings = {}
        for name, alias in _split_import_names(import_match.group(1)):
            target_module = _match_statement_module(name, statement_modules) or name
            if alias:
                bindings[alias] = target_module
            else:
                bindings[name] = target_module
                bindings.setdefault(name.split(".")[0], _bound_module_name(name, target_module))

        for occ in occurrences:
            start_line, col, _ = _get_occ_range(occ)
            target = _preceding_statement_module(modules, start_line, col)
            if target is None or not target:
                raw = _occ_source_text(file_lines, occ)
                binding = raw.split(" as ")[-1].strip() if " as " in raw else raw
                target = bindings.get(binding)
                if target is None and binding:
                    target = bindings.get(binding.split(".", 1)[0])
            if target:
                aliases[occ.symbol] = target
    return aliases


_MAX_POS = 1 << 30


def _in_spans(spans: list[tuple[int, int, int, int]], line: int, col: int) -> bool:
    """True when 1-based ``line`` and 0-based str-index ``col`` lie inside one of the sorted,
    disjoint ``spans``."""
    idx = bisect.bisect_right(spans, (line, col, _MAX_POS, _MAX_POS)) - 1
    return idx >= 0 and (line, col) < (spans[idx][2], spans[idx][3])


_TYPE_AST_ROLES = frozenset(
    {
        RefRole.PACKAGE_QUALIFIER,
        RefRole.STRUCT_LITERAL,
        RefRole.TYPE_REF,
        RefRole.ANNOTATION,
    }
)
_CALL_AST_ROLES = frozenset({RefRole.METHOD_CALL, RefRole.CONSTRUCTOR_CALL})
_TSX_EXTS = (".tsx", ".jsx", ".js", ".mjs", ".cjs")


def _ast_role_language(unit_language: str, rel_path: str) -> str:
    """Pick the Tree-sitter grammar used to classify AST roles for a JS/TS file.

    Every JS extension is parsed as TSX, because JSX inside a `.js`/`.jsx` file
    is otherwise misread (a component in JSX comes back as a type reference and
    a call in JSX children as unknown). Only `.ts`/`.mts`/`.cts` keeps the plain
    TypeScript grammar, where `<T>value` casts make TSX unsafe.
    """
    if unit_language in ("typescript", "javascript") and rel_path.lower().endswith(_TSX_EXTS):
        return "tsx"
    return unit_language


def derive_ref_kind(
    occ: Occurrence,
    last_suffix: str = "",
    *,
    is_import: bool = False,
    line_text: str = "",
    tier2_ref_kind: str | None = None,
    in_python_brace_block: bool = False,
    language: str = "",
    in_annotation: bool = False,
    ast_role: RefRole | None = None,
) -> str:
    """Derive reference kind (call/import/type/read/write) from an occurrence.

    ``in_annotation`` marks an occurrence inside a Java annotation (from the Tier 2
    syntax tree): the annotation type is a ``type`` reference and its elements and
    constant arguments are ``read`` references, never calls.

    ``ast_role`` is the Tree-sitter role from ``arch_indexer.core.ast_roles``: an
    unambiguous type, call or import role outranks the SCIP syntax heuristics
    below, but the call signals still outrank ``DECORATOR``, so a call target or
    argument inside a decorator keeps its ``call`` kind and only the remaining
    decorator references become ``type``.
    """
    roles = occ.symbol_roles
    if roles & SymbolRole.Import or is_import:
        return "import"
    if roles & SymbolRole.WriteAccess:
        return "write"
    if in_annotation:
        return "type" if last_suffix == "#" else "read"
    if ast_role is not None:
        if ast_role == RefRole.IMPORT:
            return "import"
        if ast_role in _TYPE_AST_ROLES:
            return "type"
        if ast_role in _CALL_AST_ROLES:
            return "call"

    syntax = occ.syntax_kind
    if (
        syntax in (SyntaxKind.IdentifierFunction, SyntaxKind.IdentifierMacro)
        or last_suffix.endswith(").")
        or tier2_ref_kind == "call"
    ):
        return "call"

    if syntax in (SyntaxKind.IdentifierType, SyntaxKind.IdentifierBuiltinType):
        return "type"

    is_local = occ.symbol.startswith("local ")
    go_term = language == "go" and last_suffix == "."
    if (last_suffix == "#" or is_local or go_term) and line_text:
        ranges = occ.range
        if len(ranges) >= 2:
            start_col = ranges[1]
            end_col = (
                ranges[2] if len(ranges) == 3 else (ranges[3] if len(ranges) >= 4 else start_col)
            )
        elif language == "go" and occ.HasField("single_line_range"):
            start_col = occ.single_line_range.start_character
            end_col = occ.single_line_range.end_character
        elif language == "go" and occ.HasField("multi_line_range"):
            start_col = occ.multi_line_range.start_character
            end_col = occ.multi_line_range.end_character
        else:
            start_col = 0
            end_col = 0
        if end_col <= start_col and start_col < len(line_text):
            m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", line_text[start_col:])
            if m:
                end_col = start_col + m.end()
        before_text = line_text[:start_col].rstrip()
        after_text = line_text[end_col:].lstrip() if end_col <= len(line_text) else ""
        if (
            after_text.startswith("(")
            or before_text.endswith("new")
            or re.search(r"\bnew$", before_text)
        ):
            return "call"
        if go_term:
            return "read"
        # A ": Type" annotation is never taken from inside a Python dict or set
        # literal, where the colon belongs to a key / value pair instead.
        annotation_colon = (
            before_text.endswith(":")
            and not in_python_brace_block
            and before_text.count("{") <= before_text.count("}")
        )
        if (
            annotation_colon
            or before_text.endswith("->")
            or before_text.endswith("[")
            or re.search(r"\bclass\s+\w+\s*\(", before_text)
        ):
            return "type"
        if language == "go" and last_suffix == "#" and not after_text.startswith(("{", "(")):
            return "type"

    if ast_role == RefRole.DECORATOR:
        return "type"

    return "read"


def _read_varint(stream: Any, first: bytes = b"") -> int:
    value = 0
    shift = 0
    raw = first
    while True:
        if not raw:
            raw = stream.read(1)
            if not raw:
                raise ValueError("Truncated varint in SCIP file")
        byte = raw[0]
        raw = b""
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value
        shift += 7
        if shift > 63:
            raise ValueError("Invalid varint in SCIP file")


def _iter_unit_scip(scip_path: Path, language: str) -> Iterator[tuple[int, Any]]:
    reversed_modules = False
    for field_num, msg in iter_scip_file(scip_path):
        if language == "rust" and field_num == 1 and msg.tool_info.name == "rust-analyzer":
            reversed_modules = _rust_analyzer_reverses_modules(msg.tool_info.version)
        if language == "rust" and field_num in (2, 3):
            _qualify_rust_symbols(msg, reversed_modules)
        yield field_num, msg


def iter_scip_file(scip_path: Path | str) -> Iterator[tuple[int, Any]]:
    """Stream chunks from an index.scip binary protobuf file.

    Yields (field_num, message) where:
    - 1: Metadata
    - 2: Document
    - 3: SymbolInformation (external_symbol)
    """
    with open(scip_path, "rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        while True:
            first = stream.read(1)
            if not first:
                return
            tag = _read_varint(stream, first)
            field_num = tag >> 3
            wire_type = tag & 0x07
            if field_num <= 0:
                raise ValueError(f"Invalid protobuf field number: {field_num}")
            if wire_type == 2:
                length = _read_varint(stream)
                if stream.tell() + length > size:
                    raise ValueError("Truncated length-delimited field in SCIP file")
                chunk = stream.read(length)
                if field_num == 1:
                    meta = Metadata()
                    meta.ParseFromString(chunk)
                    yield (1, meta)
                elif field_num == 2:
                    doc = Document()
                    doc.ParseFromString(chunk)
                    yield (2, doc)
                elif field_num == 3:
                    ext = SymbolInformation()
                    ext.ParseFromString(chunk)
                    yield (3, ext)
            elif wire_type == 0:
                _read_varint(stream)
            elif wire_type == 1:
                if len(stream.read(8)) != 8:
                    raise ValueError("Truncated 64-bit field in SCIP file")
            elif wire_type == 5:
                if len(stream.read(4)) != 4:
                    raise ValueError("Truncated 32-bit field in SCIP file")
            else:
                raise ValueError(f"Unsupported protobuf wire type: {wire_type}")


def _range_lines(
    start_line_0: int, start_char: int, end_line_0: int, end_char: int
) -> tuple[int, int, int]:
    start_line = start_line_0 + 1
    end_line = end_line_0 if end_line_0 > start_line_0 and end_char == 0 else end_line_0 + 1
    return start_line, start_char, end_line


def _get_occ_range(occ: Occurrence) -> tuple[int, int, int]:
    """Return (start_line_1based, col_0based, end_line_1based)."""
    if len(occ.range) >= 4:
        return _range_lines(occ.range[0], occ.range[1], occ.range[2], occ.range[3])
    if len(occ.range) == 3:
        start_line = occ.range[0] + 1
        return start_line, occ.range[1], start_line
    if occ.HasField("single_line_range"):
        start_line = occ.single_line_range.line + 1
        return start_line, occ.single_line_range.start_character, start_line
    if occ.HasField("multi_line_range"):
        r = occ.multi_line_range
        return _range_lines(r.start_line, r.start_character, r.end_line, r.end_character)
    return 1, 0, 1


def _get_enclosing_range(
    occ: Occurrence, fallback_start: int, fallback_end: int
) -> tuple[int, int]:
    """Return enclosing (start_line_1based, end_line_1based) if present."""
    if len(occ.enclosing_range) >= 4:
        enc_start, _, enc_end = _range_lines(
            occ.enclosing_range[0],
            occ.enclosing_range[1],
            occ.enclosing_range[2],
            occ.enclosing_range[3],
        )
        return enc_start, enc_end
    if len(occ.enclosing_range) == 3:
        enc_start = occ.enclosing_range[0] + 1
        return enc_start, enc_start
    if occ.HasField("single_line_enclosing_range"):
        enc_start = occ.single_line_enclosing_range.line + 1
        return enc_start, enc_start
    if occ.HasField("multi_line_enclosing_range"):
        r = occ.multi_line_enclosing_range
        enc_start, _, enc_end = _range_lines(
            r.start_line, r.start_character, r.end_line, r.end_character
        )
        return enc_start, enc_end
    return fallback_start, fallback_end


def _has_enclosing_range(occ: Occurrence) -> bool:
    return (
        bool(occ.enclosing_range)
        or occ.HasField("single_line_enclosing_range")
        or occ.HasField("multi_line_enclosing_range")
    )


def _definition_start_positions(doc: Document) -> list[tuple[int, int]]:
    starts: set[tuple[int, int]] = set()
    for occ in doc.occurrences:
        if not occ.symbol or occ.symbol.startswith("local "):
            continue
        if not occ.symbol_roles & SymbolRole.Definition:
            continue
        start_line, col, _ = _get_occ_range(occ)
        starts.add((start_line, col))
    return sorted(starts)


_TRIVIA_PREFIXES = ("#", "//", "/*", "*", "*/")


def _is_trivia_line(line: str, indent: int) -> bool:
    """True when a line is blank or a comment that is not nested in the body."""
    stripped = line.strip()
    if not stripped:
        return True
    if len(line) - len(line.lstrip()) > indent:
        return False
    return stripped.startswith(_TRIVIA_PREFIXES)


def _fallback_definition_span(
    file_lines: list[str],
    start_line: int,
    start_col: int,
    starts: list[tuple[int, int]],
    language: str,
) -> tuple[int, int, int | None]:
    """Bound a declaration that has no SCIP enclosing range to its own source.

    Returns ``(hash_start_col, end_line, hash_end_col)``. The span stops at the
    next sibling declaration - including a sibling that begins on the same
    physical line - and drops trailing blank or comment-only trivia so edits
    outside the declaration never change its body hash.
    """
    if not (1 <= start_line <= len(file_lines)):
        return 0, start_line, None
    current_line = file_lines[start_line - 1]
    current_indent = len(current_line) - len(current_line.lstrip())

    idx = bisect.bisect_left(starts, (start_line, start_col))
    hash_start_col = 0
    if idx > 0 and starts[idx - 1][0] == start_line:
        # Start after the previous statement's terminator on this line so a
        # sibling declaration on the left never enters this body hash.
        masked = _masked_source_lines([current_line], language)[0]
        terminator = max(masked.rfind(";", 0, start_col), masked.rfind("}", 0, start_col))
        if terminator >= 0:
            rest = current_line[terminator + 1 :]
            hash_start_col = terminator + 1 + (len(rest) - len(rest.lstrip()))

    next_idx = bisect.bisect_right(starts, (start_line, start_col), lo=idx)
    for i in range(next_idx, len(starts)):
        line_no, col = starts[i]
        if line_no > len(file_lines):
            break
        next_line = file_lines[line_no - 1]
        next_indent = len(next_line) - len(next_line.lstrip())
        if next_indent > current_indent:
            continue
        if line_no == start_line:
            return hash_start_col, start_line, col
        end_line = line_no - 1
        while end_line > start_line and _is_trivia_line(file_lines[end_line - 1], current_indent):
            end_line -= 1
        return hash_start_col, end_line, None

    end_line = len(file_lines)
    while end_line > start_line and _is_trivia_line(file_lines[end_line - 1], current_indent):
        end_line -= 1
    return hash_start_col, end_line, None


def _definition_body_text(
    file_lines: list[str],
    start_line: int,
    start_col: int,
    end_line: int,
    end_col: int | None,
) -> str:
    """Slice a declaration's source lines, honouring same-line sibling bounds."""
    if not file_lines or not (1 <= start_line <= len(file_lines)):
        return ""
    end_line = min(max(end_line, start_line), len(file_lines))
    segments: list[str] = []
    for line_no in range(start_line, end_line + 1):
        line = file_lines[line_no - 1]
        offset = start_col if line_no == start_line else 0
        if offset:
            line = line[offset:]
        if line_no == end_line and end_col is not None:
            line = line[: max(end_col - offset, 0)]
        segments.append(line)
    return "\n".join(segments)


def _parse_project_root(project_root: str | Path | None) -> Path | None:
    if not project_root:
        return None
    if isinstance(project_root, Path):
        return project_root
    raw = str(project_root).strip()
    if not raw:
        return None
    if raw.startswith("file://"):
        parsed = urlparse(raw)
        if parsed.netloc and parsed.netloc not in ("", "localhost"):
            return None
        path_str = url2pathname(unquote(parsed.path))
        return Path(path_str) if path_str else None
    return Path(raw)


def _resolve_relative_path(
    doc_path: str, unit: IndexUnit, search_roots: list[Path]
) -> tuple[str, Path] | None:
    if not doc_path:
        return None
    root_resolved = unit.root_dir.resolve()
    doc_p = Path(doc_path)
    if doc_p.is_absolute():
        resolved = doc_p.resolve()
        if not resolved.is_relative_to(root_resolved):
            return None
        return resolved.relative_to(root_resolved).as_posix(), resolved

    fallback_candidate: Path | None = None
    for base in search_roots:
        candidate = (base / doc_path).resolve()
        if not candidate.is_relative_to(root_resolved):
            return None
        if fallback_candidate is None:
            fallback_candidate = candidate
        if candidate.is_file():
            return candidate.relative_to(root_resolved).as_posix(), candidate

    if fallback_candidate is not None:
        return fallback_candidate.relative_to(root_resolved).as_posix(), fallback_candidate
    return None


def _is_internal_fqname(fqname: str, internal: set[str]) -> bool:
    """True when an fqname or one of its namespace parents is defined in the index."""
    if not internal or not fqname:
        return False
    parts = fqname.split(".")
    return any(".".join(parts[:length]) in internal for length in range(1, len(parts) + 1))


def _defined_fqname_prefixes(defined_symbols: set[str]) -> set[str]:
    prefixes: set[str] = set()
    for symbol in defined_symbols:
        _, fqname, _, _ = parse_scip_symbol(symbol)
        parts = fqname.split(".")
        for i in range(1, len(parts)):
            prefixes.add(".".join(parts[:i]))
    return prefixes


def _doc_fqnames(doc: Document) -> list[str]:
    fqnames: list[str] = []
    for occ in doc.occurrences:
        if occ.symbol_roles & SymbolRole.Definition and not occ.symbol.startswith("local "):
            fqnames.append(parse_scip_symbol(occ.symbol)[1])
    for sym_info in doc.symbols:
        if not sym_info.symbol.startswith("local "):
            fqnames.append(parse_scip_symbol(sym_info.symbol)[1])
    return [fqname for fqname in fqnames if fqname]


def _doc_module_prefix(doc: Document) -> str:
    """Return the SCIP module fqname shared by the document's defined symbols."""
    candidates: list[str] = []
    seen: set[str] = set()

    def add(symbol: str) -> None:
        if not symbol or symbol.startswith("local "):
            return
        simple_name, fqname, _, suffix = parse_scip_symbol(symbol)
        if suffix not in ("/", ":"):
            return
        if suffix == ":" and simple_name == "__init__":
            fqname = fqname.removesuffix(".__init__")
        if fqname and fqname not in seen:
            seen.add(fqname)
            candidates.append(fqname)

    for occ in doc.occurrences:
        add(occ.symbol)
    for sym_info in doc.symbols:
        add(sym_info.symbol)

    defined = _doc_fqnames(doc)
    matching = [
        candidate
        for candidate in candidates
        if any(fqname == candidate or fqname.startswith(candidate + ".") for fqname in defined)
    ]
    if matching:
        return max(matching, key=lambda candidate: (len(candidate), candidate))
    return ""


def _scip_module_prefix(language: str, rel_path: str) -> str:
    if language == "python":
        mod_path = rel_path[:-3] if rel_path.endswith(".py") else rel_path
        parts = [part for part in mod_path.split("/") if part]
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        return ".".join(parts)
    if language == "typescript":
        return rel_path.replace("/", ".")
    return ""


def _module_fqname(fqname: str, last_suffix: str) -> str:
    """Drop the SCIP package descriptor so module fqnames match stored module names."""
    return fqname.removesuffix(".__init__") if last_suffix == ":" else fqname


def _align_fqname(fqname: str, renames: dict[str, str]) -> str:
    """Replace the longest matching SCIP module prefix with the plugin module name."""
    if not renames or not fqname:
        return fqname
    cur = fqname
    while cur:
        module = renames.get(cur)
        if module is not None:
            if len(cur) == len(fqname):
                return module
            return module + fqname[len(cur) :]
        dot = cur.rfind(".")
        if dot < 0:
            break
        cur = cur[:dot]
    return fqname


def _module_for_file(
    unit: IndexUnit,
    rel_path: str,
    content_bytes: bytes | None,
    module_by_path: dict[str, str] | None,
    module_cache: dict[tuple[str, ...], Any] | None = None,
) -> str:
    if module_by_path is not None and rel_path in module_by_path:
        return module_by_path[rel_path]
    if unit.language == "python":
        from arch_indexer.plugins.python_plugin import _module_info

        return _module_info(unit.root_dir, rel_path, module_cache)[0]
    if unit.language == "typescript":
        from arch_indexer.plugins.typescript_plugin import _module_name

        return _module_name(rel_path)
    if unit.language == "java" and content_bytes is not None:
        from arch_indexer.plugins.java_plugin import _extract_package_from_source

        pkg = _extract_package_from_source(content_bytes)
        if pkg:
            return pkg
    if unit.language == "go":
        from arch_indexer.plugins.go_plugin import _module_for_go_file

        return _module_for_go_file(unit.root_dir, rel_path, content_bytes, unit)
    return unit.name


def ingest_scip(
    scip_path: Path,
    unit: IndexUnit,
    *,
    work_dir: Path | None = None,
    tier2_result: IndexResult | None = None,
    symbol_context: dict[str, Any] | None = None,
) -> IndexResult:
    """Ingest SCIP protobuf file into unit result and delete temporary .scip file."""
    try:
        return _parse_scip_payload(
            scip_path,
            unit,
            work_dir=work_dir,
            tier2_result=tier2_result,
            symbol_context=symbol_context,
        )
    finally:
        scip_path.unlink(missing_ok=True)


# Closed allowlist of external SCIP indexer CLIs ``run_scip_tool_tier1`` may spawn.
_TIER1_SCIP_TOOL_ALLOWLIST = frozenset({"scip-dotnet", "rust-analyzer"})


def run_scip_tool_tier1(
    unit: IndexUnit,
    *,
    tool_name: str,
    runtime_name: str,
    work_dir: Path,
    cmd_builder: Callable[[Path, Path], list[str]],
    limits: dict[str, Any],
    tier2_fn: Callable[[], IndexResult],
    symbol_context: dict[str, Any] | None = None,
    cwd_scip_fallback: bool = False,
) -> IndexResult | FallbackSignal:
    """Run an external SCIP CLI tool for Tier 1 indexing or return a FallbackSignal."""
    if limits.get("offline"):
        return FallbackSignal(
            reason="offline_unsupported",
            message=f"{tool_name} is skipped in --offline mode; using Tier-2 tree-sitter",
        )

    from arch_indexer.core.toolchain import check_host_runtimes, check_tool_status, get_cache_dir

    if tool_name not in _TIER1_SCIP_TOOL_ALLOWLIST:
        return FallbackSignal(
            reason="tool_unavailable",
            message=f"{tool_name} is not an allowlisted SCIP tool; using Tier-2 tree-sitter",
        )
    cache_dir = get_cache_dir(limits.get("cache_dir"))
    rt = check_host_runtimes(unit.root_dir).get(runtime_name)
    if rt is None or not rt.available:
        detail = rt.message if rt else f"{runtime_name} not found in PATH"
        return FallbackSignal(
            reason="tool_unavailable",
            message=f"{runtime_name} runtime unavailable ({detail}); using Tier-2 tree-sitter",
        )
    tool_status = check_tool_status(tool_name, cache_dir=cache_dir)
    if not tool_status.installed or not tool_status.install_path:
        return FallbackSignal(
            reason="tool_unavailable",
            message=f"{tool_name} is not installed; using Tier-2 tree-sitter",
        )
    if Path(tool_status.install_path).name != tool_name:
        return FallbackSignal(
            reason="tool_unavailable",
            message=f"{tool_name} resolved to unexpected executable; using Tier-2 tree-sitter",
        )
    scip_file = scip_output_path(limits.get("scip_tmp_dir"), unit, cache_dir)
    scip_file.unlink(missing_ok=True)
    argv = cmd_builder(tool_status.install_path, scip_file)
    if not argv or argv[0] != str(tool_status.install_path):
        return FallbackSignal(
            reason="tool_unavailable",
            message=f"{tool_name} command does not start with its executable; using Tier-2",
        )
    cwd_scip = work_dir / "index.scip"
    cwd_scip_preexisted = cwd_scip.exists()
    timeout = int(limits.get("unit_timeout_sec", 120))
    try:
        proc = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit -- argv[0] is the resolved executable of a tool in the closed _TIER1_SCIP_TOOL_ALLOWLIST; no shell  # noqa: E501
            argv,
            shell=False,
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        scip_file.unlink(missing_ok=True)
        if cwd_scip_fallback and not cwd_scip_preexisted:
            cwd_scip.unlink(missing_ok=True)
        return FallbackSignal(reason="timeout", message=f"{tool_name} timed out after {timeout}s")
    except OSError as exc:
        scip_file.unlink(missing_ok=True)
        return FallbackSignal(reason="build_failure", message=f"Failed to run {tool_name}: {exc}")
    if (
        proc.returncode == 0
        and cwd_scip_fallback
        and not scip_file.is_file()
        and cwd_scip.is_file()
        and not cwd_scip_preexisted
    ):
        try:
            scip_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(cwd_scip), str(scip_file))
        except OSError as exc:
            cwd_scip.unlink(missing_ok=True)
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(
                reason="build_failure", message=f"Failed to move {tool_name} output: {exc}"
            )
    elif cwd_scip_fallback and not cwd_scip_preexisted:
        cwd_scip.unlink(missing_ok=True)
    if proc.returncode != 0 or not scip_file.is_file() or scip_file.stat().st_size == 0:
        scip_file.unlink(missing_ok=True)
        out = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
        return FallbackSignal(
            reason="build_failure", message=out or f"{tool_name} exit {proc.returncode}"
        )
    try:
        return ingest_scip(
            scip_file,
            unit,
            work_dir=work_dir,
            tier2_result=tier2_fn(),
            symbol_context=symbol_context,
        )
    except Exception as exc:
        scip_file.unlink(missing_ok=True)
        return FallbackSignal(reason="build_failure", message=f"SCIP ingest failed: {exc}")


def _parse_scip_payload(
    scip_path: Path,
    unit: IndexUnit,
    *,
    work_dir: Path | None = None,
    tier2_result: IndexResult | None = None,
    symbol_context: dict[str, Any] | None = None,
) -> IndexResult:
    if scip_path.stat().st_size == 0:
        raise ValueError(f"SCIP index file is empty: {scip_path}")

    files: list[dict[str, Any]] = []
    symbols: list[dict[str, Any]] = []
    references: list[dict[str, Any]] = []
    unresolved_refs: list[dict[str, Any]] = []
    symbol_relations: list[dict[str, Any]] = []
    metadata_project_root: Path | None = None

    document_count = 0
    metadata_encoding = 0
    defined_by_doc: dict[str, set[str]] = {}
    ext_sym_kind_by_str: dict[str, int] = {}
    for field_num, msg in _iter_unit_scip(scip_path, unit.language):
        if field_num == 1:
            metadata_encoding = msg.text_document_encoding
            if msg.project_root:
                metadata_project_root = _parse_project_root(msg.project_root)
        elif field_num == 3:
            if msg.symbol and msg.kind:
                ext_sym_kind_by_str[msg.symbol] = int(msg.kind)
        elif field_num == 2:
            document_count += 1
            doc_symbols = defined_by_doc.setdefault(msg.relative_path, set())
            for sym_info in msg.symbols:
                if sym_info.symbol:
                    doc_symbols.add(sym_info.symbol)
            for occ in msg.occurrences:
                if (occ.symbol_roles & SymbolRole.Definition) and occ.symbol:
                    doc_symbols.add(occ.symbol)

    if not document_count and tier2_result is None:
        raise ValueError(f"SCIP index file contains no documents: {scip_path}")

    root_resolved = unit.root_dir.resolve()
    search_roots: list[Path] = []
    for raw_root in (
        work_dir,
        metadata_project_root,
        _parse_project_root(unit.metadata.get("project_root")),
        unit.root_dir,
    ):
        if raw_root is None:
            continue
        resolved_base = raw_root.resolve()
        if resolved_base.is_relative_to(root_resolved) and resolved_base not in search_roots:
            search_roots.append(resolved_base)
    if not search_roots:
        search_roots.append(root_resolved)

    allowed_paths = {f.resolve() for f in unit.files} if unit.files else None

    defined_symbols: set[str] = set()
    for doc_path, doc_symbols in defined_by_doc.items():
        resolved = _resolve_relative_path(doc_path, unit, search_roots)
        if resolved is None:
            continue
        _, full_path = resolved
        if allowed_paths is not None and full_path not in allowed_paths:
            continue
        defined_symbols.update(doc_symbols)
    namespace_prefixes = _defined_fqname_prefixes(defined_symbols)
    defined_fqnames = {
        parse_scip_symbol(symbol)[1] for symbol in defined_symbols if parse_scip_symbol(symbol)[1]
    }
    defined_by_doc.clear()

    module_by_path = {f["path"]: f["module"] for f in tier2_result.files} if tier2_result else None
    module_cache: dict[tuple[str, ...], Any] = {}
    tier2_symbols = tier2_result.symbols if tier2_result else []
    tier2_refs: dict[tuple[str, int, int], list[tuple[str, str]]] = {}
    annotation_spans = tier2_result.annotation_spans if tier2_result else {}
    for ref in tier2_result.references if tier2_result else []:
        tier2_refs.setdefault((ref["file_path"], ref["line"], ref["col"]), []).append(
            (ref["symbol_fqname"], ref["ref_kind"])
        )
    renames: dict[str, str] = {}
    repo_fqnames: set[str] = set()
    repo_modules: set[str] = set()
    sub_prefixes = [
        base.relative_to(root_resolved).as_posix() + "/"
        for base in search_roots
        if base != root_resolved
    ]
    tsconfig_rel = unit.metadata.get("tsconfig") if isinstance(unit.metadata, dict) else None
    if isinstance(tsconfig_rel, str):
        tsconfig_norm = tsconfig_rel.replace("\\", "/")
        while tsconfig_norm.startswith("./"):
            tsconfig_norm = tsconfig_norm[2:]
        if "/" in tsconfig_norm:
            tsconfig_dir = tsconfig_norm.rsplit("/", 1)[0]
            if tsconfig_dir:
                tsconfig_prefix = tsconfig_dir + "/"
                if tsconfig_prefix not in sub_prefixes:
                    sub_prefixes.append(tsconfig_prefix)
    if symbol_context:
        for file_rec in symbol_context.get("file_records", {}).get(unit.language, []):
            module = file_rec.get("module", "")
            fpath = file_rec.get("path", "")
            prefix = _scip_module_prefix(unit.language, fpath)
            if prefix and module and prefix != module:
                renames.setdefault(prefix, module)
            for sub_p in sub_prefixes:
                if fpath.startswith(sub_p):
                    sub_prefix = _scip_module_prefix(unit.language, fpath[len(sub_p) :])
                    if sub_prefix and module and sub_prefix != module:
                        renames[sub_prefix] = module
        repo_fqnames.update(symbol_context.get("fqnames", {}).get(unit.language, set()))
        repo_modules.update(symbol_context.get("modules", {}).get(unit.language, set()))
    internal_fqnames = defined_fqnames | repo_fqnames | repo_modules

    tier2_by_key: dict[tuple[str, int, str], dict[str, Any]] = {}
    tier2_by_name: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for sym in tier2_symbols:
        if "visibility" not in sym:
            continue
        tier2_by_key.setdefault((sym["file_path"], sym["start_line"], sym["name"]), sym)
        tier2_by_name.setdefault((sym["file_path"], sym["name"]), []).append(sym)

    seen_refs: set[tuple[str, int, int, str, str]] = set()
    seen_unresolved: set[tuple[str, int, str]] = set()
    seen_relations: set[tuple[str, str, str]] = set()
    doc_sym_kind_by_str: dict[str, int] = {}

    for field_num, doc in _iter_unit_scip(scip_path, unit.language):
        if field_num != 2:
            continue
        resolved = _resolve_relative_path(doc.relative_path, unit, search_roots)
        if resolved is None:
            continue
        rel_path, full_path = resolved
        if allowed_paths is not None and full_path.resolve() not in allowed_paths:
            continue

        file_lines: list[str] = []
        content_bytes: bytes | None = None
        if full_path.is_file():
            try:
                content_bytes = full_path.read_bytes()
                file_sha256 = hashlib.sha256(content_bytes).hexdigest()
                file_lines = content_bytes.decode("utf-8", errors="replace").splitlines()
                line_count = len(file_lines)
            except OSError:
                file_sha256 = ""
                line_count = 0
        else:
            file_sha256 = ""
            line_count = 0

        module = _module_for_file(unit, rel_path, content_bytes, module_by_path, module_cache)
        doc_rel = doc.relative_path.replace("\\", "/")
        while doc_rel.startswith("./"):
            doc_rel = doc_rel[2:]
        # Rust symbols are already crate-qualified; a doc prefix would be a ``mod`` it declares.
        doc_prefix = (
            ""
            if unit.language == "rust"
            else _doc_module_prefix(doc) or _scip_module_prefix(unit.language, doc_rel or rel_path)
        )
        if doc_prefix and module and doc_prefix != module:
            renames[doc_prefix] = module
        for sub_p in sub_prefixes:
            if rel_path.startswith(sub_p):
                sub_prefix = _scip_module_prefix(unit.language, rel_path[len(sub_p) :])
                if sub_prefix and module and sub_prefix != module:
                    renames[sub_prefix] = module
        files.append(
            {
                "path": rel_path,
                "language": unit.language,
                "sha256": file_sha256,
                "line_count": line_count,
                "module": module,
                "tier": IndexingTier.TIER1.value,
                "fallback_reason": None,
                "ecosystem": ecosystem_for_language(unit.language),
            }
        )

        _normalize_occurrence_columns(
            doc, file_lines, _document_position_encoding(doc, metadata_encoding)
        )
        ast_language = _ast_role_language(unit.language, rel_path)
        ast_roles: dict[tuple[int, int], RefRole] = {}
        py_call_qualifiers: dict[tuple[int, int], tuple[str, RefRole]] = {}
        if content_bytes is not None:
            ref_positions = list(
                dict.fromkeys(_get_occ_range(occ)[:2] for occ in doc.occurrences if occ.symbol)
            )
            if ref_positions:
                ast_roles = classify_ast_roles(content_bytes, ast_language, ref_positions)
                if ast_language == "python":
                    unknown_pos = [p for p in ref_positions if ast_roles.get(p) == RefRole.UNKNOWN]
                    if unknown_pos:
                        py_call_qualifiers = classify_python_call_qualifiers(
                            content_bytes, unknown_pos
                        )
        masked_lines = _masked_source_lines(file_lines, unit.language)
        brace_depth_at_line: list[int] = []
        depth = 0
        for masked_line in masked_lines:
            brace_depth_at_line.append(depth)
            depth += masked_line.count("{") - masked_line.count("}")

        import_info = _import_info(file_lines, unit.language)
        resolved_import_spans: set[tuple[int, int, int, int]] = set()
        local_aliases = _local_import_aliases(doc, file_lines, import_info, module)
        relative_modules = (
            _relative_module_bindings(doc, file_lines, import_info, module, rel_path)
            if unit.language == "python"
            else {}
        )
        definition_starts = _definition_start_positions(doc)
        sym_info_by_str: dict[str, SymbolInformation] = {s.symbol: s for s in doc.symbols}
        for sym_key, sym_val in sym_info_by_str.items():
            if sym_key and sym_val.kind:
                doc_sym_kind_by_str[sym_key] = int(sym_val.kind)
        def_line_by_sym: dict[str, int] = {}

        for occ in doc.occurrences:
            sym_str = occ.symbol
            if not sym_str:
                continue
            is_local = sym_str.startswith("local ")
            if is_local and sym_str not in local_aliases:
                continue

            start_line, col, end_line = _get_occ_range(occ)
            is_import_occ = _in_import_span(start_line, col, import_info.spans)
            is_definition = bool(occ.symbol_roles & SymbolRole.Definition)
            if is_local:
                if is_definition and not is_import_occ:
                    continue
                is_definition = False
                fqname = local_aliases[sym_str]
                if not is_import_occ:
                    fqname += _attribute_chain(file_lines, occ)
                simple_name = fqname.rsplit(".", 1)[-1]
                inferred_kind = "variable"
                last_suffix = ""
            else:
                simple_name, fqname, inferred_kind, last_suffix = parse_scip_symbol(sym_str)
                if is_import_occ and unit.language == "python":
                    relative_fqname = _relative_import_module(
                        file_lines,
                        import_info,
                        start_line,
                        col,
                        module,
                        rel_path,
                        fqname,
                        last_suffix,
                    )
                    if relative_fqname:
                        fqname = relative_fqname
                elif unit.language == "python" and last_suffix in ("/", ":"):
                    bound_module = relative_modules.get(_module_fqname(fqname, last_suffix))
                    if bound_module:
                        fqname = bound_module
            if is_import_occ and not is_definition and not is_local:
                import_fqname = _module_fqname(fqname, last_suffix)
                if sym_str in defined_symbols or _is_internal_fqname(
                    import_fqname, internal_fqnames
                ):
                    for span in import_info.spans:
                        span_start_line, span_start_col, span_end_line, span_end_col = span
                        if (
                            (span_start_line, span_start_col)
                            <= (start_line, col)
                            < (
                                span_end_line,
                                span_end_col,
                            )
                        ):
                            resolved_import_spans.add(span)
                            break
            if simple_name == "<clinit>" or last_suffix in ("()", "[]"):
                continue
            if (
                not is_definition
                and last_suffix == "/"
                and sym_str not in defined_symbols
                and fqname in namespace_prefixes
            ):
                continue
            info = sym_info_by_str.get(sym_str)

            if is_definition:
                def_line_by_sym.setdefault(sym_str, start_line)
                display_name = info.display_name if (info and info.display_name) else simple_name
                if display_name == "<init>":
                    display_name = simple_name
                kind = (
                    SCIP_KIND_MAP.get(info.kind, inferred_kind)
                    if (info and info.kind)
                    else inferred_kind
                )
                if kind == "module":
                    continue

                enc_start, enc_end = _get_enclosing_range(occ, start_line, end_line)
                tier2_meta = tier2_by_key.get((rel_path, start_line, display_name))
                if tier2_meta is None:
                    containing = [
                        candidate
                        for candidate in tier2_by_name.get((rel_path, display_name), ())
                        if candidate["start_line"] <= start_line <= candidate["end_line"]
                    ]
                    if containing:
                        tier2_meta = max(containing, key=lambda c: c["start_line"])
                if tier2_meta and tier2_meta.get("end_line"):
                    enc_end = max(enc_end, tier2_meta["end_line"])
                fallback_span: tuple[int, int, int | None] | None = None
                if tier2_meta is None and not _has_enclosing_range(occ):
                    fallback_span = _fallback_definition_span(
                        file_lines, start_line, col, definition_starts, unit.language
                    )
                    enc_end = max(enc_end, fallback_span[1])
                if file_lines and 1 <= start_line <= len(file_lines):
                    enc_end = min(max(enc_end, start_line), len(file_lines))
                if (
                    tier2_meta
                    and tier2_meta.get("body_sha256")
                    and tier2_meta.get("name") == display_name
                ):
                    body_sha256 = tier2_meta["body_sha256"]
                else:
                    hash_start = enc_start if 1 <= enc_start <= len(file_lines) else start_line
                    if file_lines and 1 <= hash_start <= len(file_lines):
                        hash_end = max(enc_end, hash_start)
                        hash_start_col = 0
                        hash_end_col: int | None = None
                        if fallback_span is not None and hash_end == fallback_span[1]:
                            hash_start_col, _, hash_end_col = fallback_span
                        body_text = _definition_body_text(
                            file_lines, hash_start, hash_start_col, hash_end, hash_end_col
                        )
                        body_sha256 = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
                    else:
                        body_sha256 = hashlib.sha256(display_name.encode("utf-8")).hexdigest()
                tier2_kind = (tier2_meta or {}).get("kind")
                if kind == "variable" and tier2_kind in ("function", "method"):
                    kind = tier2_kind
                elif kind == "class" and tier2_kind == "record":
                    kind = "record"
                # Tier 2 span columns only describe this symbol when both agree on the lines.
                span_start_col: int | None = None
                span_end_col: int | None = None
                if tier2_meta and tier2_meta.get("start_line") == start_line:
                    span_start_col = tier2_meta.get("start_col")
                    if tier2_meta.get("end_line") == enc_end:
                        span_end_col = tier2_meta.get("end_col")

                symbols.append(
                    {
                        "fqname": _module_fqname(fqname, last_suffix),
                        "name": display_name,
                        "kind": kind,
                        "file_path": rel_path,
                        "start_line": start_line,
                        "end_line": enc_end,
                        "body_sha256": body_sha256,
                        "visibility": (tier2_meta or {}).get("visibility"),
                        "decorators_json": (tier2_meta or {}).get("decorators_json"),
                        "start_col": span_start_col,
                        "end_col": span_end_col,
                        "docstring": (tier2_meta or {}).get("docstring"),
                    }
                )
            else:
                is_import_line = is_import_occ
                line_str = (
                    file_lines[start_line - 1]
                    if file_lines and 1 <= start_line <= len(file_lines)
                    else ""
                )
                masked_line = (
                    masked_lines[start_line - 1]
                    if masked_lines and 1 <= start_line <= len(masked_lines)
                    else ""
                )
                t2_kind = None
                ref_fqname = _module_fqname(fqname, last_suffix)
                if not is_import_line:
                    aligned_fqname = _align_fqname(ref_fqname, renames)
                    tier2_candidates = tier2_refs.get((rel_path, start_line, col), ())
                    if not tier2_candidates and line_str:
                        # Tier 2 columns are UTF-8 byte offsets; SCIP columns are str indices.
                        byte_col = len(line_str[:col].encode("utf-8", "surrogatepass"))
                        if byte_col != col:
                            tier2_candidates = tier2_refs.get((rel_path, start_line, byte_col), ())
                    for target, kind in tier2_candidates:
                        if target == aligned_fqname:
                            t2_kind = kind
                            break
                if 1 <= start_line <= len(brace_depth_at_line):
                    before_col = masked_line[:col]
                    open_braces = (
                        brace_depth_at_line[start_line - 1]
                        + before_col.count("{")
                        - before_col.count("}")
                    )
                else:
                    open_braces = 0
                ast_role = ast_roles.get((start_line, col))
                if (
                    unit.language == "python"
                    and ast_role == RefRole.UNKNOWN
                    and not is_local
                    and last_suffix not in ("/", ":")
                ):
                    qual = py_call_qualifiers.get((start_line, col))
                    if qual is not None and qual[0] == simple_name:
                        ast_role = RefRole.CONSTRUCTOR_CALL if last_suffix == "#" else qual[1]
                ref_kind = derive_ref_kind(
                    occ,
                    last_suffix,
                    is_import=is_import_line,
                    line_text=masked_line,
                    tier2_ref_kind=t2_kind,
                    in_python_brace_block=unit.language == "python" and open_braces > 0,
                    language=unit.language,
                    in_annotation=_in_spans(annotation_spans.get(rel_path, ()), start_line, col),
                    ast_role=ast_role,
                )
                if (
                    unit.language == "python"
                    and ast_role == RefRole.UNKNOWN
                    and (is_local or last_suffix in ("/", ":"))
                ):
                    # scip-python anchors qualified calls on imported modules at the
                    # module identifier: a namespace symbol (`httpx/__init__:`) when the
                    # package is installed, an import-bound `local N` alias otherwise
                    # (whose simple_name is already the attribute-chain callee). The
                    # role follows the called member; ref_kind is left unchanged.
                    qual = py_call_qualifiers.get((start_line, col))
                    if qual is not None and (not is_local or qual[0] == simple_name):
                        ast_role = qual[1]
                ref_role_value = ast_role.value if ast_role else None
                ref_key = (rel_path, start_line, col, ref_fqname, ref_kind)
                if ref_key not in seen_refs:
                    seen_refs.add(ref_key)
                    references.append(
                        {
                            "symbol_fqname": ref_fqname,
                            "file_path": rel_path,
                            "line": start_line,
                            "col": col,
                            "ref_kind": ref_kind,
                            "ref_role": ref_role_value,
                        }
                    )

                if is_local or sym_str not in defined_symbols:
                    # scip-python emits imported modules as external namespace symbols
                    # (`requests/__init__:`) with ReadAccess roles, so classify unresolved
                    # refs by symbol resolution rather than by derived ref kind. Local
                    # symbols bound by an import count only when the bound target is
                    # external - an internal module alias stays resolved.
                    raw_symbol = _module_fqname(fqname, last_suffix)
                    if is_local and _is_internal_fqname(raw_symbol, internal_fqnames):
                        continue
                    unresolved_key = (rel_path, start_line, raw_symbol)
                    if unresolved_key not in seen_unresolved:
                        seen_unresolved.add(unresolved_key)
                        unresolved_refs.append(
                            {
                                "file_path": rel_path,
                                "line": start_line,
                                "raw_symbol": raw_symbol,
                                "language": unit.language,
                                "ref_kind": ref_kind,
                                "ref_role": ref_role_value,
                            }
                        )

        if unit.language == "typescript":
            for import_line, module_specifier in _typescript_external_imports(
                file_lines, import_info.spans, resolved_import_spans
            ):
                unresolved_key = (rel_path, import_line, module_specifier)
                if unresolved_key not in seen_unresolved:
                    seen_unresolved.add(unresolved_key)
                    unresolved_refs.append(
                        {
                            "file_path": rel_path,
                            "line": import_line,
                            "raw_symbol": module_specifier,
                            "language": unit.language,
                            "ref_kind": "import",
                            "ref_role": RefRole.IMPORT.value,
                        }
                    )

        for sym_str, info in sorted(sym_info_by_str.items()):
            if not info.relationships:
                continue
            _, from_fq_raw, from_inferred, from_suffix = parse_scip_symbol(sym_str)
            from_kind = SCIP_KIND_MAP.get(info.kind, from_inferred) if info.kind else from_inferred
            if from_kind == "module":
                continue
            from_fqname = _module_fqname(from_fq_raw, from_suffix)
            sym_line = def_line_by_sym.get(sym_str)
            for rel in info.relationships:
                if not rel.is_implementation or not rel.symbol:
                    continue
                target_info = sym_info_by_str.get(rel.symbol)
                target_kind_val = (
                    int(target_info.kind)
                    if (target_info and target_info.kind)
                    else doc_sym_kind_by_str.get(rel.symbol)
                    or ext_sym_kind_by_str.get(rel.symbol)
                    or 0
                )
                _, to_fq_raw, to_inferred, to_suffix = parse_scip_symbol(rel.symbol)
                to_kind = (
                    SCIP_KIND_MAP.get(target_kind_val, to_inferred)
                    if target_kind_val
                    else to_inferred
                )
                if (
                    from_kind in ("method", "function")
                    or to_kind in ("method", "function")
                    or to_suffix == "()."
                ):
                    rel_kind = "overrides"
                elif to_kind == "interface":
                    rel_kind = "implements"
                else:
                    rel_kind = "extends"
                to_fqname = _module_fqname(to_fq_raw, to_suffix)
                rel_key = (from_fqname, rel_kind, to_fqname)
                if rel_key not in seen_relations:
                    seen_relations.add(rel_key)
                    symbol_relations.append(
                        {
                            "source_fqname": from_fqname,
                            "target_fqname": to_fqname,
                            "kind": rel_kind,
                            "file_path": rel_path,
                            "line": int(sym_line or 1),
                            "tier": IndexingTier.TIER1.value,
                        }
                    )

    if unit.files and not files and tier2_result is None:
        raise ValueError(f"SCIP index yielded no matching documents for unit {unit.unit_id}")

    if renames:
        for sym in symbols:
            sym["fqname"] = _align_fqname(sym["fqname"], renames)
        for ref in references:
            ref["symbol_fqname"] = _align_fqname(ref["symbol_fqname"], renames)
        for unresolved in unresolved_refs:
            unresolved["raw_symbol"] = _align_fqname(unresolved["raw_symbol"], renames)
        for srel in symbol_relations:
            srel["source_fqname"] = _align_fqname(srel["source_fqname"], renames)
            srel["target_fqname"] = _align_fqname(srel["target_fqname"], renames)

    if repo_fqnames or repo_modules:

        def is_repo_internal(raw_symbol: str) -> bool:
            if raw_symbol in repo_fqnames or raw_symbol in repo_modules:
                return True
            parent = raw_symbol.rsplit(".", 1)[0]
            return parent != raw_symbol and (parent in repo_fqnames or parent in repo_modules)

        unresolved_refs = [u for u in unresolved_refs if not is_repo_internal(u["raw_symbol"])]

    uncovered_paths: set[str] = set()
    if tier2_result is not None:
        covered_paths = {f["path"] for f in files}
        for file_rec in tier2_result.files:
            if file_rec["path"] in covered_paths:
                continue
            partial = dict(file_rec)
            partial["tier"] = IndexingTier.TIER2.value
            partial["fallback_reason"] = "partial_scip_coverage"
            files.append(partial)
            uncovered_paths.add(partial["path"])
        if uncovered_paths:
            symbols.extend(
                sym for sym in tier2_result.symbols if sym["file_path"] in uncovered_paths
            )
            references.extend(
                ref for ref in tier2_result.references if ref["file_path"] in uncovered_paths
            )
            unresolved_refs.extend(
                ref for ref in tier2_result.unresolved_refs if ref["file_path"] in uncovered_paths
            )
        if unit.language == "typescript" and covered_paths:
            scip_sym_fqnames = {sym["fqname"] for sym in symbols}
            scip_sym_keys = {(sym["file_path"], sym["start_line"], sym["name"]) for sym in symbols}
            for sym in tier2_result.symbols:
                if sym["file_path"] not in covered_paths or sym.get("kind") != "variable":
                    continue
                sym_key = (sym["file_path"], sym["start_line"], sym["name"])
                if sym["fqname"] in scip_sym_fqnames or sym_key in scip_sym_keys:
                    continue
                symbols.append(dict(sym))
                scip_sym_fqnames.add(sym["fqname"])
                scip_sym_keys.add(sym_key)

            known_sym_fqnames = scip_sym_fqnames | repo_fqnames
            for sym in tier2_result.symbols:
                known_sym_fqnames.add(sym["fqname"])
            scip_ref_positions = {
                (ref["file_path"], int(ref["line"]), int(ref.get("col") or 0))
                for ref in references
                if ref["file_path"] in covered_paths
            }
            seen_merged_refs: set[tuple[str, int, int, str, str]] = set()
            for ref in tier2_result.references:
                if ref["file_path"] not in covered_paths or ref.get("ref_kind") != "call":
                    continue
                if ref["symbol_fqname"] in known_sym_fqnames:
                    continue
                line_no = int(ref["line"])
                col_no = int(ref.get("col") or 0)
                if (ref["file_path"], line_no, col_no) in scip_ref_positions:
                    continue
                ref_key = (
                    ref["file_path"],
                    line_no,
                    col_no,
                    ref["symbol_fqname"],
                    ref["ref_kind"],
                )
                if ref_key not in seen_merged_refs:
                    seen_merged_refs.add(ref_key)
                    references.append(dict(ref))
        if tier2_result.symbol_relations:
            scip_from_pairs = {
                (r["source_fqname"], r["target_fqname"])
                for r in symbol_relations
                if r["kind"] in ("implements", "extends")
            }
            for t2rel in tier2_result.symbol_relations:
                pair = (t2rel["source_fqname"], t2rel["target_fqname"])
                if t2rel.get("file_path") in uncovered_paths or pair not in scip_from_pairs:
                    rel_key = (t2rel["source_fqname"], t2rel["kind"], t2rel["target_fqname"])
                    if rel_key not in seen_relations:
                        seen_relations.add(rel_key)
                        symbol_relations.append(dict(t2rel))

    aligned_entrypoints: list[dict[str, Any]] = []
    entrypoints = tier2_result.entrypoints if tier2_result else []
    if entrypoints:
        sym_by_exact: dict[tuple[str, int, str], str] = {}
        sym_by_line: dict[tuple[str, int], str] = {}
        sym_by_name_in_file: dict[tuple[str, str], list[dict[str, Any]]] = {}
        var_by_line: dict[tuple[str, int], str] = {}
        var_by_name_in_file: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for s in symbols:
            sym_by_exact.setdefault((s["file_path"], s["start_line"], s["name"]), s["fqname"])
            if s["kind"] in ("function", "method"):
                sym_by_line.setdefault((s["file_path"], s["start_line"]), s["fqname"])
                sym_by_name_in_file.setdefault((s["file_path"], s["name"]), []).append(s)
            elif s["kind"] == "variable":
                var_by_line.setdefault((s["file_path"], s["start_line"]), s["fqname"])
                var_by_name_in_file.setdefault((s["file_path"], s["name"]), []).append(s)

        tier2_start_by_name: dict[tuple[str, str], int] = {}
        tier2_by_fq: dict[str, dict[str, Any]] = {}
        for sym in tier2_symbols:
            tier2_start_by_name.setdefault((sym["file_path"], sym["name"]), sym["start_line"])
            tier2_by_fq.setdefault(sym["fqname"], sym)

        def _best_symbol_match(
            candidates: list[dict[str, Any]],
            target_start: int,
            target_end: int,
            *,
            symmetric_proximity: bool,
        ) -> str | None:
            best_key: tuple[int, int] | None = None
            best_fq: str | None = None
            for cand in candidates:
                c_start = cand["start_line"]
                c_end = cand["end_line"]
                overlaps = c_start <= target_end and target_start <= c_end
                if symmetric_proximity:
                    near = abs(c_start - target_start) <= 5
                else:
                    near = target_start <= c_start <= target_start + 5
                if not (overlaps or near):
                    continue
                key = (0 if overlaps else 1, abs(c_start - target_start))
                if best_key is None or key < best_key:
                    best_key = key
                    best_fq = cand["fqname"]
            return best_fq

        for ep in entrypoints:
            ep_copy = dict(ep)
            fp = ep_copy.get("file_path", "")
            line = ep_copy.get("line", 0)
            name = ep_copy.get("name", "")
            ep_fq = ep_copy.get("symbol_fqname") or ""
            is_synthetic_block = ep_copy.get("block_end_line") is not None or "<module>" in ep_fq
            matched_fq = sym_by_exact.get((fp, line, name))
            if matched_fq is None and ep_fq in tier2_by_fq:
                t2 = tier2_by_fq[ep_fq]
                matched_fq = sym_by_exact.get(
                    (t2["file_path"], t2["start_line"], t2["name"])
                ) or sym_by_line.get((t2["file_path"], t2["start_line"]))
                if matched_fq is None:
                    t2_start = t2["start_line"]
                    t2_end = t2.get("end_line") or t2_start
                    matched_fq = _best_symbol_match(
                        sym_by_name_in_file.get((t2["file_path"], t2["name"]), []),
                        t2_start,
                        t2_end,
                        symmetric_proximity=True,
                    )
            if matched_fq is None:
                matched_fq = sym_by_line.get((fp, line))
            if matched_fq is None:
                tier2_start = tier2_start_by_name.get((fp, name))
                if tier2_start is not None:
                    matched_fq = sym_by_exact.get((fp, tier2_start, name)) or sym_by_line.get(
                        (fp, tier2_start)
                    )
            if matched_fq is None:
                matched_fq = _best_symbol_match(
                    sym_by_name_in_file.get((fp, name), []),
                    line,
                    line,
                    symmetric_proximity=False,
                )
            if matched_fq is None and not is_synthetic_block:
                if ep_fq in tier2_by_fq:
                    t2 = tier2_by_fq[ep_fq]
                    matched_fq = var_by_line.get((t2["file_path"], t2["start_line"]))
                    if matched_fq is None:
                        t2_start = t2["start_line"]
                        t2_end = t2.get("end_line") or t2_start
                        matched_fq = _best_symbol_match(
                            var_by_name_in_file.get((t2["file_path"], t2["name"]), []),
                            t2_start,
                            t2_end,
                            symmetric_proximity=True,
                        )
                elif not ep_fq:
                    matched_fq = var_by_line.get((fp, line))
                    if matched_fq is None:
                        matched_fq = _best_symbol_match(
                            var_by_name_in_file.get((fp, name), []),
                            line,
                            line,
                            symmetric_proximity=False,
                        )
            if matched_fq is not None:
                ep_copy["symbol_fqname"] = matched_fq
            aligned_entrypoints.append(ep_copy)

    if aligned_entrypoints:
        aligned_entrypoints = enrich_scip_entrypoints(
            aligned_entrypoints,
            symbols=symbols,
            references=references,
            symbol_relations=symbol_relations,
            unit_root=unit.root_dir,
        )

    return IndexResult(
        unit_id=unit.unit_id,
        tier=IndexingTier.TIER1,
        success=True,
        scip_path=None,
        symbols_count=len(symbols),
        files_indexed=[unit.root_dir / f["path"] for f in files],
        unresolved_refs=unresolved_refs,
        fallback_reason=None,
        error_message=None,
        files=files,
        symbols=symbols,
        references=references,
        entrypoints=aligned_entrypoints,
        infra_artifacts=[],
        facts=list(tier2_result.facts) if tier2_result else [],
        symbol_relations=symbol_relations,
    )
