"""Read-only queries over a repository's local ``index.db``.

Every query is deterministic and line-oriented: text output puts ``path:line`` on
each location row, while ``--json`` returns the same rows as structured data.
The database is opened in SQLite read-only mode; querying never creates or
migrates an index.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from arch_indexer.callgraph import (
    CALLER_SYMBOL_KINDS,
    build_call_graph,
    build_caller_index,
    resolve_enclosing_caller,
    resolve_enclosing_symbol,
)
from arch_indexer.config import get_cache_dir, get_repo_cache_id
from arch_indexer.core.auth_status import (
    AUTH_STATUS_PROTECTED,
    load_allow_anonymous_routes,
    resolve_route_auth_status,
)
from arch_indexer.core.entrypoints import (
    count_entrypoints_in_files,
    get_entrypoint,
    list_entrypoints,
)
from arch_indexer.core.proof import annotate_def_proof, annotate_edge_proofs
from arch_indexer.graph import _build_modules, git_head
from arch_indexer.source_scope import filter_rows, in_scope

DEFAULT_QUERY_LIMIT: int = 100
DEFAULT_MODULE_SUMMARY_CAP: int = 20
DEFAULT_FLOW_DEPTH: int = 6
DEFAULT_REACH_MAX_DEPTH: int = 12
DEFAULT_REACH_MAX_CHAINS: int = 20

_MODULE_SUMMARY_SECTIONS = ("files", "symbols", "entrypoints", "all")

_ALL_REF_KINDS = ("call", "read", "write", "type", "import")
_DEFAULT_REF_KINDS = ("call", "read", "write", "type")

_REQUIRED_TABLES = {"entrypoints", "files", "references", "symbols"}

# Entrypoint kinds whose line marks file/module scope rather than a call site, so no
# indexed symbol encloses them.
_MODULE_SCOPE_ENTRYPOINT_KINDS = frozenset({"cli", "main"})

_SYMBOL_COLUMNS = "fqname, name, kind, file_path, start_line, end_line, visibility"
_SYMBOL_SELECT = f"SELECT {_SYMBOL_COLUMNS} FROM symbols"
_SYMBOL_ORDER = " ORDER BY file_path, start_line, end_line, fqname"


class QueryError(RuntimeError):
    """A user-facing query failure (missing index, unknown symbol/module/entrypoint)."""


class SymbolNotFoundError(QueryError):
    """Raised when a symbol lookup misses, carrying normalised query and suggestions."""

    def __init__(
        self,
        query: str,
        normalised: str,
        suggestions: list[dict[str, Any]],
        message: str | None = None,
    ) -> None:
        self.query = query
        self.normalised = normalised
        self.suggestions = suggestions
        if message is None:
            lines = [f"symbol not found: {query} (normalised: {normalised})"]
            if suggestions:
                lines.append("Did you mean:")
                for cand in suggestions:
                    lines.append(f"  {cand['fqname']}  ({cand['file_path']}:{cand['line']})")
            message = "\n".join(lines)
        super().__init__(message)


@dataclass(frozen=True)
class Resolution:
    """Result of resolving a user-supplied symbol spelling against ``index.db``."""

    query: str
    normalised: str
    signature_hint: str | None = None
    definitions: list[dict[str, Any]] = field(default_factory=list)
    fqnames: list[str] = field(default_factory=list)
    match_kind: str = "none"

    @property
    def found(self) -> bool:
        return bool(self.definitions or self.fqnames)


def _index_db_path(repo: str | Path, cache_dir: str | Path | None) -> Path:
    repo_id = get_repo_cache_id(repo)
    return get_cache_dir(cache_dir) / "repos" / repo_id / "index.db"


def _git_toplevel(path: Path) -> Path | None:
    """Return ``git -C <path> rev-parse --show-toplevel`` as a resolved Path, or ``None``."""
    if not path.is_dir():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    raw = proc.stdout.strip()
    if not raw:
        return None
    return Path(os.path.realpath(raw))


def _resolve_repo_index(repo: str | Path, cache_dir: str | Path | None) -> tuple[Path, Path]:
    """Locate ``index.db`` for ``repo`` or its nearest indexed ancestor directory."""
    requested = Path(os.path.expanduser(str(repo)))
    real_target = Path(os.path.realpath(requested))
    direct_db = _index_db_path(real_target, cache_dir)
    if direct_db.is_file():
        return real_target, direct_db

    for ancestor in real_target.parents:
        cand_db = _index_db_path(ancestor, cache_dir)
        if cand_db.is_file():
            sys.stderr.write(f"Note: using index of {ancestor} (queried from {real_target})\n")
            return ancestor, cand_db

    git_root = _git_toplevel(real_target)
    advice_target = git_root if git_root is not None else requested
    raise QueryError(
        f"no index found for {requested} (expected {direct_db}); "
        f"run 'arch-indexer index {advice_target}' from the repository root"
    )


def _open_index(repo: str | Path, cache_dir: str | Path | None) -> tuple[sqlite3.Connection, Path]:
    """Open index.db read-only and return ``(connection, resolved_repo_root)``."""
    resolved_root, db_path = _resolve_repo_index(repo, cache_dir)

    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True)
        conn.row_factory = sqlite3.Row
        tables = {
            row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
    except sqlite3.DatabaseError as exc:
        raise QueryError(f"index is unreadable: {db_path}: {exc}") from exc

    missing = sorted(_REQUIRED_TABLES - tables)
    if missing:
        conn.close()
        raise QueryError(
            f"index at {db_path} is incomplete (missing tables: {', '.join(missing)}); "
            f"re-run 'arch-indexer index {resolved_root}'"
        )
    return conn, resolved_root


def _match_clause(column: str, text: str) -> tuple[str, list[Any]]:
    """Match exactly or as a case-sensitive dotted suffix (``name`` matches ``pkg.name``)."""
    suffix = f".{text}"
    clause = f"({column} = ? OR (length({column}) >= ? AND substr({column}, -?) = ?))"
    return clause, [text, len(suffix), len(suffix), suffix]


def _prefix_clause(column: str, text: str) -> tuple[str, list[Any]]:
    """Match a column exactly or as a case-sensitive dotted prefix (``pkg`` matches ``pkg.mod``)."""
    prefix = f"{text}."
    clause = f"({column} = ? OR substr({column}, 1, ?) = ?)"
    return clause, [text, len(prefix), prefix]


def _module_id_paths(
    conn: sqlite3.Connection, module: str, include_tests: bool
) -> list[str] | None:
    """Resolve a canonical module id (``mod:<key>``) or bare key to its file paths.

    Module ids are emitted by ``graph.json`` and ``master-index.json``; they are derived
    with the same grouping rules as the graph so this query accepts exactly the ids a
    worker reads from a work packet. Returns ``None`` when the argument matches no module
    id, so a bare-name caller can still fall back to the dotted package namespace.
    """
    file_rows = filter_rows(
        [dict(row) for row in conn.execute("SELECT path, language, module, tier FROM files")],
        include_tests,
        key="path",
    )
    modules, module_by_file, _tier_by_file = _build_modules(file_rows)
    requested = module.strip()
    bare = requested.removeprefix("mod:")
    for record in modules:
        if requested in (record["id"], record["name"]) or bare == record["name"]:
            return sorted(
                path for path, module_id in module_by_file.items() if module_id == record["id"]
            )
    return None


def _resolve_module_paths(conn: sqlite3.Connection, module: str, include_tests: bool) -> list[str]:
    """Files for a module id (``mod:<key>`` or ``<key>``) or a dotted package prefix.

    An explicit ``mod:`` id resolves strictly against canonical module ids from
    ``graph.json``/``plan``. A bare name keeps the long-standing dotted-package meaning
    when that namespace matches, and otherwise falls back to a canonical module key.
    """
    requested = module.strip()
    if requested.startswith("mod:"):
        return _module_id_paths(conn, requested, include_tests) or []
    clause, params = _prefix_clause("module", requested)
    by_prefix = [
        row["path"]
        for row in conn.execute(
            f"SELECT path FROM files WHERE {clause} ORDER BY path", params
        ).fetchall()
        if in_scope(row["path"], include_tests)
    ]
    if by_prefix:
        return by_prefix
    return _module_id_paths(conn, requested, include_tests) or []


def _symbol_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {key: row[key] for key in _SYMBOL_COLUMNS.split(", ")}


def _json_list(raw: str | None) -> list[Any]:
    if not raw:
        return []
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def _entrypoint_dict(
    row: dict[str, Any],
    *,
    module: str | None = None,
    symbol_line: int | None = None,
    allow_anonymous_routes: set[tuple[str, str, str]] | None = None,
    lang: str = "",
    guard_at: str = "",
) -> dict[str, Any]:
    from arch_indexer.core.proof import login_proof, route_proof

    login_status = resolve_route_auth_status(row, allow_anonymous_routes=allow_anonymous_routes)
    item: dict[str, Any] = {
        "id": row["id"],
        "kind": row["kind"],
        "name": row["name"],
        "method": row["method"],
        "route_or_trigger": row["route_or_trigger"],
        "file_path": row["file_path"],
        "line": row["line"],
        "symbol_line": symbol_line if symbol_line is not None else row["line"],
        "symbol_fqname": row["symbol_fqname"],
        "auth_symbols": _json_list(row["auth_symbols_json"]),
        "login_status": login_status,
        "confidence": row.get("confidence"),
        "module": module,
    }
    if str(row["kind"] or "").strip().lower() == "http":
        item["login_proof"] = login_proof(
            {**row, "login_status": login_status},
            lang,
            guard_at=guard_at,
        )
    rp = route_proof(row, lang)
    if rp is not None:
        item["route_proof"] = rp
    return item


def _enrich_entrypoint_rows(
    conn: sqlite3.Connection, rows: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    from arch_indexer.core.proof import decorator_guard_lines

    if not rows:
        return []
    allow_anon_routes = load_allow_anonymous_routes(conn)
    guard_lines = decorator_guard_lines(conn, rows)
    modules_by_file: dict[str, str | None] = {}
    langs_by_file: dict[str, str] = {}
    sym_lines: dict[tuple[str, str], int] = {}
    for file_path in dict.fromkeys(r["file_path"] for r in rows):
        file_row = conn.execute(
            "SELECT module, language FROM files WHERE path = ?", (file_path,)
        ).fetchone()
        modules_by_file[file_path] = file_row["module"] if file_row is not None else None
        langs_by_file[file_path] = str(file_row["language"] or "") if file_row is not None else ""
        for sym_row in conn.execute(
            "SELECT fqname, MIN(start_line) AS min_line FROM symbols "
            "WHERE file_path = ? GROUP BY fqname",
            (file_path,),
        ).fetchall():
            sym_lines[(sym_row["fqname"], file_path)] = sym_row["min_line"]
    return [
        _entrypoint_dict(
            row,
            module=modules_by_file.get(row["file_path"]),
            symbol_line=(
                sym_lines.get((row["symbol_fqname"], row["file_path"]))
                if row["symbol_fqname"]
                else None
            ),
            allow_anonymous_routes=allow_anon_routes,
            lang=langs_by_file.get(row["file_path"], ""),
            guard_at=guard_lines.get(row.get("id"), ""),
        )
        for row in rows
    ]


_FILE_LINE_RE = re.compile(r"^(.+):(\d+)$")


def _strip_trailing_params(text: str) -> tuple[str, str | None]:
    """Strip one trailing ``(...)`` parameter list, returning ``(base, signature_hint)``."""
    if not text.endswith(")"):
        return text, None
    depth = 0
    for idx in range(len(text) - 1, -1, -1):
        ch = text[idx]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                base = text[:idx].rstrip()
                if not base:
                    return text, None
                return base, text[idx:]
    return text, None


_GO_MOD_MODULE_RE = re.compile(r"^\s*module\s+(\S+)", re.MULTILINE)
_GO_PTR_RECV_RE = re.compile(r"\(\*([^)]+)\)")


def _go_mod_prefixes(
    conn: sqlite3.Connection, repo_root: Path | None
) -> tuple[tuple[str, str], ...]:
    """Return ``(module_path, dotted_module_dir)`` pairs for the repo's indexed ``go.mod`` files."""
    if repo_root is None or not repo_root.is_dir():
        return ()
    try:
        unit_rows = conn.execute("SELECT unit_id FROM units WHERE unit_id LIKE 'go:%'").fetchall()
    except sqlite3.Error:
        unit_rows = []
    unit_dirs = {"" if key == "root" else key for key in (str(r[0])[3:] for r in unit_rows)}
    unit_dirs.add("")
    prefixes: dict[str, str] = {}
    for rel_dir in sorted(unit_dirs):
        gm = (repo_root / rel_dir if rel_dir else repo_root) / "go.mod"
        if not gm.is_file():
            continue
        try:
            m = _GO_MOD_MODULE_RE.search(gm.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if m:
            mod_path = m.group(1).strip("\"'")
            if mod_path and mod_path not in prefixes:
                prefixes[mod_path] = rel_dir.strip("/").replace("/", ".")
    return tuple(sorted(prefixes.items(), key=lambda item: len(item[0]), reverse=True))


def _normalise_symbol_input(
    conn: sqlite3.Connection, text: str, repo_root: Path | None = None
) -> tuple[str, str | None, tuple[str, int] | None]:
    """Normalise a symbol input to canonical dotted form or ``(file_path, line)``."""
    stripped = text.strip()
    match = _FILE_LINE_RE.match(stripped)
    if match and not match.group(1).endswith(":"):
        candidate_path = match.group(1)
        if candidate_path.startswith("./"):
            candidate_path = candidate_path[2:]
        line_no = int(match.group(2))
        is_indexed_file = (
            "/" in candidate_path
            or "." in candidate_path
            or conn.execute(
                "SELECT 1 FROM files WHERE path = ? LIMIT 1", (candidate_path,)
            ).fetchone()
            is not None
        )
        if is_indexed_file:
            return f"{candidate_path}:{line_no}", None, (candidate_path, line_no)
    base, signature_hint = _strip_trailing_params(stripped)
    for mod_path, mod_dir in _go_mod_prefixes(conn, repo_root):
        if "/" in mod_path and base == mod_path:
            base = mod_dir
            break
        if base.startswith(f"{mod_path}/"):
            rest = _GO_PTR_RECV_RE.sub(r"\1", base[len(mod_path) + 1 :]).replace("/", ".")
            base = f"{mod_dir}.{rest}" if mod_dir else rest
            break
        if (
            "/" in mod_path
            and base.startswith(f"{mod_path}.")
            and "/" not in base[len(mod_path) + 1 :]
        ):
            rest = _GO_PTR_RECV_RE.sub(r"\1", base[len(mod_path) + 1 :])
            base = f"{mod_dir}.{rest}" if mod_dir else rest
            break
    normalised = base.replace("::", ".").replace("#", ".")
    return normalised, signature_hint, None


def _levenshtein_bounded(a: str, b: str, max_dist: int = 2) -> int | None:
    """Return Levenshtein edit distance if ``<= max_dist``, else ``None``."""
    if abs(len(a) - len(b)) > max_dist:
        return None
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i] + [0] * len(b)
        row_min = i
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            val = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
            curr[j] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return None
        prev = curr
    return prev[-1] if prev[-1] <= max_dist else None


def _suggest_symbols(
    conn: sqlite3.Connection, normalised: str, limit: int = 5
) -> list[dict[str, Any]]:
    """Rank up to ``limit`` near-match symbol candidates for a missed query."""
    if not normalised:
        return []
    norm_lower = normalised.lower()
    last_lower = normalised.rsplit(".", 1)[-1].lower()
    owner_prefix = normalised.rsplit(".", 1)[0].lower() if "." in normalised else ""

    seen_fq: set[str] = set()
    scored: list[tuple[tuple[int, int, int, str], dict[str, Any]]] = []
    rows = conn.execute(
        f"SELECT fqname, name, file_path, start_line FROM symbols{_SYMBOL_ORDER}"
    ).fetchall()
    for row in rows:
        fqname = row["fqname"]
        if fqname in seen_fq:
            continue
        seen_fq.add(fqname)
        name = row["name"]
        fq_lower = fqname.lower()
        name_lower = name.lower()
        fq_owner = fq_lower.rsplit(".", 1)[0] if "." in fq_lower else ""
        matches_owner = bool(
            owner_prefix and (fq_owner == owner_prefix or fq_owner.endswith(f".{owner_prefix}"))
        )
        owner_miss = 0 if matches_owner else 1
        if fq_lower == norm_lower or name_lower == norm_lower:
            rank = (0, 0, owner_miss, fqname)
        elif fq_lower.endswith(f".{norm_lower}"):
            rank = (1, 0, owner_miss, fqname)
        else:
            dist = _levenshtein_bounded(last_lower, name_lower, max_dist=2)
            if dist is None:
                continue
            rank = (2, dist, owner_miss, fqname)
        scored.append(
            (
                rank,
                {
                    "fqname": fqname,
                    "file_path": row["file_path"],
                    "line": row["start_line"],
                },
            )
        )
    scored.sort(key=lambda item: item[0])
    return [item[1] for item in scored[:limit]]


def _resolve_reexport(
    conn: sqlite3.Connection,
    text: str,
    normalised: str,
    signature_hint: str | None,
    *,
    max_hops: int = 8,
) -> Resolution | None:
    """Resolve ``normalised`` through exact dotted-prefix ``reexports`` chains."""
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "symbol_relations" not in tables:
        return None

    frontier: list[str] = [normalised]
    visited: set[str] = {normalised}

    for _ in range(max_hops):
        next_frontier: list[str] = []
        defs: list[dict[str, Any]] = []
        for current in frontier:
            parts = current.split(".")
            prefixes = [
                (".".join(parts[:k]), ".".join(parts[k:])) for k in range(len(parts), 0, -1)
            ]
            prefix_names = [p for p, _ in prefixes]
            placeholders = ",".join("?" for _ in prefix_names)
            rel_rows = conn.execute(
                f"SELECT source_fqname, target_fqname FROM symbol_relations "
                f"WHERE kind = 'reexports' AND source_fqname IN ({placeholders}) "
                f"ORDER BY source_fqname, target_fqname",
                prefix_names,
            ).fetchall()
            if not rel_rows:
                continue

            hits_by_source: dict[str, list[str]] = {}
            for rel_row in rel_rows:
                hits_by_source.setdefault(rel_row["source_fqname"], []).append(
                    rel_row["target_fqname"]
                )

            rewritten_candidates: list[str] = []
            for prefix, rest in prefixes:
                if prefix in hits_by_source:
                    for target in hits_by_source[prefix]:
                        nxt = f"{target}.{rest}" if rest else target
                        if nxt not in visited:
                            rewritten_candidates.append(nxt)
                    break

            for cand in rewritten_candidates:
                if cand in visited:
                    continue
                visited.add(cand)
                sym_rows = conn.execute(
                    f"{_SYMBOL_SELECT} WHERE fqname = ?{_SYMBOL_ORDER}", (cand,)
                ).fetchall()
                if sym_rows:
                    defs.extend(_symbol_dict(row) for row in sym_rows)
                else:
                    next_frontier.append(cand)

        if defs:
            return Resolution(
                query=text,
                normalised=normalised,
                signature_hint=signature_hint,
                definitions=defs,
                fqnames=sorted({d["fqname"] for d in defs}),
                match_kind="reexport",
            )
        if not next_frontier:
            break
        frontier = next_frontier

    return None


def _resolve_qualified_fallback(conn: sqlite3.Connection, normalised: str) -> list[sqlite3.Row]:
    """Resolve a dotted qualified symbol via leading-root stripping or segment elision.

    Runs only after exact, reexport, name, and suffix queries return empty and
    ``normalised`` has at least 3 segments (2+ dots). Returns rows only when
    exactly one distinct ``fqname`` matches so reach targets are never widened.
    """
    parts = normalised.split(".")
    if len(parts) < 3 or any(not p for p in parts):
        return []

    short_name = parts[-1]

    # Pass A: strip leading package/repo roots (stopping at >= 2 segments).
    for start_idx in range(1, len(parts) - 1):
        cand = ".".join(parts[start_idx:])
        rows = conn.execute(f"{_SYMBOL_SELECT} WHERE fqname = ?{_SYMBOL_ORDER}", (cand,)).fetchall()
        if not rows:
            clause, params = _match_clause("fqname", cand)
            rows = conn.execute(
                f"{_SYMBOL_SELECT} WHERE name = ? AND {clause}{_SYMBOL_ORDER}",
                [short_name, *params],
            ).fetchall()
            if not rows:
                rows = conn.execute(
                    f"{_SYMBOL_SELECT} WHERE {clause}{_SYMBOL_ORDER}", params
                ).fetchall()
        if rows:
            distinct_fqnames = {row["fqname"] for row in rows}
            if len(distinct_fqnames) == 1:
                return rows
            # Ambiguous at this suffix length; fall through to Pass B if eligible.
            break

    # Pass B: intermediate namespace/folder elision (first + last two segments).
    if len(parts) >= 4:
        candidates = conn.execute(
            f"{_SYMBOL_SELECT} WHERE name = ?{_SYMBOL_ORDER}", (short_name,)
        ).fetchall()
        prefix = f"{parts[0]}."
        suffix = f".{parts[-2]}.{parts[-1]}"
        matched = [
            row
            for row in candidates
            if row["fqname"].startswith(prefix) and row["fqname"].endswith(suffix)
        ]
        distinct_fqnames = {row["fqname"] for row in matched}
        if len(distinct_fqnames) == 1:
            return matched

    return []


def resolve_symbol(
    conn: sqlite3.Connection, text: str, *, repo_root: Path | None = None
) -> Resolution:
    """Resolve a symbol spelling (fqname, name, suffix, ``#``/``::``, ``(args)``, ``file:line``)."""
    normalised, signature_hint, file_line = _normalise_symbol_input(conn, text, repo_root)
    if file_line is not None:
        rel_path, line_no = file_line
        row = conn.execute(
            f"""
            {_SYMBOL_SELECT}
            WHERE file_path = ?
              AND kind IN ('function', 'method', 'class')
              AND start_line <= ?
              AND end_line >= ?
            ORDER BY (end_line - start_line) ASC,
                     CASE WHEN kind IN ('function', 'method') THEN 0 ELSE 1 END ASC,
                     start_line ASC,
                     fqname ASC
            LIMIT 1
            """,
            (rel_path, line_no, line_no),
        ).fetchone()
        if row is None:
            return Resolution(
                query=text,
                normalised=normalised,
                signature_hint=None,
                definitions=[],
                fqnames=[],
                match_kind="none",
            )
        defn = _symbol_dict(row)
        return Resolution(
            query=text,
            normalised=normalised,
            signature_hint=None,
            definitions=[defn],
            fqnames=[defn["fqname"]],
            match_kind="file_line",
        )

    if not normalised:
        return Resolution(
            query=text,
            normalised=normalised,
            signature_hint=signature_hint,
            definitions=[],
            fqnames=[],
            match_kind="none",
        )

    match_kind = "fqname"
    rows = conn.execute(
        f"{_SYMBOL_SELECT} WHERE fqname = ?{_SYMBOL_ORDER}", (normalised,)
    ).fetchall()
    if not rows:
        reexport = _resolve_reexport(conn, text, normalised, signature_hint)
        if reexport is not None:
            return reexport
    if not rows:
        match_kind = "name"
        rows = conn.execute(
            f"{_SYMBOL_SELECT} WHERE name = ?{_SYMBOL_ORDER}", (normalised,)
        ).fetchall()
    if not rows:
        match_kind = "suffix"
        clause, params = _match_clause("fqname", normalised)
        if "." in normalised and not any(ch in normalised for ch in ("(", ")", "#", "/")):
            short_name = normalised.rsplit(".", 1)[1]
            rows = conn.execute(
                f"{_SYMBOL_SELECT} WHERE name = ? AND {clause}{_SYMBOL_ORDER}",
                [short_name, *params],
            ).fetchall()
        if not rows:
            rows = conn.execute(
                f"{_SYMBOL_SELECT} WHERE {clause}{_SYMBOL_ORDER}", params
            ).fetchall()
    if not rows and normalised.count(".") >= 2:
        match_kind = "qualified_fallback"
        rows = _resolve_qualified_fallback(conn, normalised)
    if rows:
        defs = [_symbol_dict(row) for row in rows]
        fqnames = sorted({d["fqname"] for d in defs})
        return Resolution(
            query=text,
            normalised=normalised,
            signature_hint=signature_hint,
            definitions=defs,
            fqnames=fqnames,
            match_kind=match_kind,
        )

    ref_rows = conn.execute(
        'SELECT DISTINCT symbol_fqname FROM "references" WHERE symbol_fqname = ? '
        "ORDER BY symbol_fqname",
        (normalised,),
    ).fetchall()
    if not ref_rows:
        clause, params = _match_clause("symbol_fqname", normalised)
        ref_rows = conn.execute(
            f'SELECT DISTINCT symbol_fqname FROM "references" WHERE {clause} '
            "ORDER BY symbol_fqname",
            params,
        ).fetchall()
    if ref_rows:
        return Resolution(
            query=text,
            normalised=normalised,
            signature_hint=signature_hint,
            definitions=[],
            fqnames=[row["symbol_fqname"] for row in ref_rows],
            match_kind="reference",
        )

    return Resolution(
        query=text,
        normalised=normalised,
        signature_hint=signature_hint,
        definitions=[],
        fqnames=[],
        match_kind="none",
    )


def _resolve_dispatch_targets(
    conn: sqlite3.Connection,
    fqnames: list[str],
    *,
    skip_owner_for: frozenset[str] = frozenset(),
) -> dict[str, tuple[str, list[str]]]:
    """Map overridden/supertype target fqnames to ``(relation, source_fqnames)``."""
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "symbol_relations" not in tables:
        return {}

    targets: dict[str, tuple[str, list[str]]] = {}

    def record(target_fq: str, relation: str, source_fq: str) -> None:
        if target_fq in targets:
            existing_rel, sources = targets[target_fq]
            if source_fq not in sources:
                sources.append(source_fq)
            targets[target_fq] = (existing_rel, sources)
        else:
            targets[target_fq] = (relation, [source_fq])

    for fqname in fqnames:
        direct_rows = conn.execute(
            "SELECT target_fqname FROM symbol_relations "
            "WHERE source_fqname = ? AND kind = 'overrides' ORDER BY target_fqname",
            (fqname,),
        ).fetchall()
        for row in direct_rows:
            record(row["target_fqname"], "overrides", fqname)

        if "." in fqname and fqname not in skip_owner_for:
            owner_fq, member_name = fqname.rsplit(".", 1)
            owner_rows = conn.execute(
                "SELECT target_fqname, kind FROM symbol_relations "
                "WHERE source_fqname = ? AND kind IN ('implements', 'extends') "
                "ORDER BY kind, target_fqname",
                (owner_fq,),
            ).fetchall()
            for row in owner_rows:
                candidate = f"{row['target_fqname']}.{member_name}"
                if candidate in targets:
                    record(candidate, row["kind"], fqname)
                    continue
                exists = (
                    conn.execute(
                        "SELECT 1 FROM symbols WHERE fqname = ? LIMIT 1", (candidate,)
                    ).fetchone()
                    or conn.execute(
                        'SELECT 1 FROM "references" WHERE symbol_fqname = ? LIMIT 1', (candidate,)
                    ).fetchone()
                )
                if exists is not None:
                    record(candidate, row["kind"], fqname)

    return targets


def _find_override_via(
    conn: sqlite3.Connection, fqnames: list[str], *, include_tests: bool = False
) -> list[dict[str, Any]]:
    """Find supertype/overridden targets and their in-scope reference counts."""
    targets = _resolve_dispatch_targets(conn, fqnames)
    via: list[dict[str, Any]] = []
    for target_fqname in sorted(targets):
        relation, _sources = targets[target_fqname]
        ref_count = sum(
            1
            for r in conn.execute(
                'SELECT file_path FROM "references" WHERE symbol_fqname = ?', (target_fqname,)
            )
            if in_scope(r["file_path"], include_tests)
        )
        via.append(
            {
                "fqname": target_fqname,
                "count": ref_count,
                "relation": relation,
            }
        )
    return via


def _receiver_names_owner(receiver: str, fqname: str) -> bool:
    """Whether a receiver expression names the owner type of ``fqname``."""
    owner = fqname.rsplit(".", 1)[0].rsplit(".", 1)[-1]
    owner_key = owner.lower().replace("_", "")
    return any(
        token.lower().replace("_", "") == owner_key
        for token in re.findall(r"[A-Za-z_]\w*", receiver)
    )


def build_distinct_ref_fqnames_by_leaf(conn: sqlite3.Connection) -> dict[str, tuple[str, ...]]:
    """Build a leaf-name -> sorted unresolved reference fqnames lookup map."""
    sym_fqnames = {row[0] for row in conn.execute("SELECT fqname FROM symbols")}
    grouped: dict[str, list[str]] = {}
    for (fqname,) in conn.execute('SELECT DISTINCT symbol_fqname FROM "references"'):
        if fqname not in sym_fqnames:
            grouped.setdefault(fqname.rsplit(".", 1)[-1], []).append(fqname)
    return {leaf: tuple(sorted(fqs)) for leaf, fqs in grouped.items()}


def _receiver_reference_fqnames(
    conn: sqlite3.Connection,
    definitions: list[dict[str, Any]],
    *,
    bare_name: bool = False,
    ref_fqnames_by_leaf: Mapping[str, Sequence[str]] | None = None,
) -> list[str]:
    """Reference keys Tier-2 writes as receiver text for a method/function.

    Tree-sitter cannot always resolve an instance call to its defining fqname, so the
    index stores the source receiver text (``svc.submit``, ``Svc().submit``) as the
    reference key. When a resolved definition has no direct rows, those keys are its
    call sites. A key that names an indexed symbol is a real target (for example an
    interface method) rather than a receiver-text alias.

    A bare name resolves every definition with that name, so every matching receiver
    key belongs to the result (``self.execute``, ``d.paint``). A qualified spelling
    names one owner, so only receiver keys naming that owner are kept, unless the name
    is defined once in the index and no other owner can be confused with it.
    """
    by_name: dict[str, list[dict[str, Any]]] = {}
    for definition in definitions:
        if definition["kind"] in ("function", "method"):
            by_name.setdefault(definition["name"], []).append(definition)
    if not by_name:
        return []

    fallback: set[str] = set()
    for name, same_name_defs in by_name.items():
        all_defs = conn.execute(
            "SELECT fqname FROM symbols WHERE name = ? AND kind IN ('function', 'method')",
            (name,),
        ).fetchall()
        if ref_fqnames_by_leaf is not None and "." not in name:
            candidates = ref_fqnames_by_leaf.get(name, ())
        else:
            clause, params = _match_clause("r.symbol_fqname", name)
            rows = conn.execute(
                f'SELECT DISTINCT r.symbol_fqname FROM "references" r WHERE {clause} '
                "AND NOT EXISTS (SELECT 1 FROM symbols s WHERE s.fqname = r.symbol_fqname) "
                "ORDER BY r.symbol_fqname",
                params,
            ).fetchall()
            candidates = [row["symbol_fqname"] for row in rows]
        for key in candidates:
            receiver = key.rsplit(".", 1)[0] if "." in key else ""
            if (
                bare_name
                or len(all_defs) == 1
                or any(
                    _receiver_names_owner(receiver, definition["fqname"])
                    for definition in same_name_defs
                )
            ):
                fallback.add(key)
    return sorted(fallback)


def query_def(
    conn: sqlite3.Connection, symbol: str, *, repo_root: Path | None = None
) -> list[dict[str, Any]]:
    resolution = resolve_symbol(conn, symbol, repo_root=repo_root)
    if not resolution.definitions:
        raise SymbolNotFoundError(
            symbol, resolution.normalised, _suggest_symbols(conn, resolution.normalised)
        )
    return resolution.definitions


def _parse_ref_kinds(kind: str | Sequence[str] | None) -> tuple[list[str], bool]:
    if kind is None:
        return sorted(_DEFAULT_REF_KINDS), False
    raw_parts = kind.split(",") if isinstance(kind, str) else kind
    parsed = {str(part).strip().lower() for part in raw_parts if str(part).strip()}
    if not parsed:
        raise QueryError("--kind requires at least one reference kind")
    unknown = parsed - set(_ALL_REF_KINDS) - {"all"}
    if unknown:
        raise QueryError(
            f"unknown --kind: {', '.join(sorted(unknown))} "
            "(expected call, read, write, type, import, or all)"
        )
    if "all" in parsed:
        return sorted(_ALL_REF_KINDS), True
    return sorted(parsed), False


def _attach_callers(conn: sqlite3.Connection, rows: list[dict[str, Any]]) -> None:
    """Annotate each reference row with its innermost enclosing caller fqname or ``None``."""
    if not rows:
        return
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    has_synth = "synthetic_symbols" in tables
    kind_placeholders = ", ".join("?" for _ in CALLER_SYMBOL_KINDS)
    sym_rows: list[dict[str, Any]] = []
    synth_rows: list[dict[str, Any]] = []
    for file_path in sorted({row["file_path"] for row in rows}):
        sym_rows.extend(
            dict(r)
            for r in conn.execute(
                f"SELECT fqname, kind, file_path, start_line, end_line, start_col, end_col "
                f"FROM symbols WHERE file_path = ? AND kind IN ({kind_placeholders})",
                (file_path, *CALLER_SYMBOL_KINDS),
            ).fetchall()
        )
        if has_synth:
            synth_rows.extend(
                dict(r)
                for r in conn.execute(
                    "SELECT fqname, kind, file_path, start_line, end_line, start_col, end_col "
                    "FROM synthetic_symbols WHERE file_path = ? AND kind = 'block'",
                    (file_path,),
                ).fetchall()
            )

    callers_by_file = build_caller_index(sym_rows, synth_rows, include_variables=True)
    for ref in rows:
        ref["caller"] = resolve_enclosing_caller(
            callers_by_file, ref["file_path"], ref["line"], ref.get("col")
        )


def _query_refs_detail(
    conn: sqlite3.Connection,
    symbol: str,
    limit: int = DEFAULT_QUERY_LIMIT,
    *,
    include_tests: bool = False,
    kind: str | Sequence[str] | None = None,
    include_members: bool = True,
    via_dispatch: bool = False,
    ref_fqnames_by_leaf: (
        Mapping[str, Sequence[str]] | Callable[[], Mapping[str, Sequence[str]]] | None
    ) = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Resolve ``symbol`` and return references plus caller, member, via and ambiguity metadata."""
    kinds, is_all_kinds = _parse_ref_kinds(kind)
    resolution = resolve_symbol(conn, symbol, repo_root=repo_root)
    if not resolution.fqnames:
        raise SymbolNotFoundError(
            symbol, resolution.normalised, _suggest_symbols(conn, resolution.normalised)
        )

    ambiguous = len(resolution.fqnames) > 1
    counts_by_fq: dict[str, int] = {fq: 0 for fq in resolution.fqnames}
    seen: dict[tuple[str, str, int, int, str], dict[str, Any]] = {}

    kind_sql = "" if is_all_kinds else f" AND ref_kind IN ({', '.join('?' for _ in kinds)})"
    kind_params: list[Any] = [] if is_all_kinds else list(kinds)

    def record_row(
        row: sqlite3.Row,
        *,
        attr_fq: str | None = None,
        member: str | None = None,
        via: str | None = None,
        match: str | None = None,
    ) -> bool:
        if not in_scope(row["file_path"], include_tests):
            return False
        key = (row["symbol_fqname"], row["file_path"], row["line"], row["col"], row["ref_kind"])
        if key in seen:
            return False
        item = dict(row)
        if member is not None:
            item["member"] = member
        if via is not None:
            item["via"] = via
        if match is not None:
            item["match"] = match
        seen[key] = item
        if attr_fq is not None:
            counts_by_fq[attr_fq] = counts_by_fq.get(attr_fq, 0) + 1
        return True

    placeholders = ", ".join("?" for _ in resolution.fqnames)
    for row in conn.execute(
        f"""
        SELECT symbol_fqname, file_path, line, col, ref_kind
        FROM "references"
        WHERE symbol_fqname IN ({placeholders}){kind_sql}
        """,
        [*resolution.fqnames, *kind_params],
    ):
        record_row(row, attr_fq=row["symbol_fqname"])

    if include_members and "call" in kinds and resolution.definitions:
        class_fqs = sorted(
            {d["fqname"] for d in resolution.definitions if d["kind"] in ("class", "interface")}
        )
        for class_fq in class_fqs:
            prefix = f"{class_fq}."
            for row in conn.execute(
                """
                SELECT symbol_fqname, file_path, line, col, ref_kind
                FROM "references"
                WHERE substr(symbol_fqname, 1, ?) = ?
                  AND ref_kind = 'call'
                """,
                (len(prefix), prefix),
            ):
                record_row(
                    row,
                    attr_fq=class_fq,
                    member=row["symbol_fqname"][len(prefix) :],
                )

    if via_dispatch:
        class_like = frozenset(
            d["fqname"] for d in resolution.definitions if d["kind"] in ("class", "interface")
        )
        dispatch_targets = _resolve_dispatch_targets(
            conn, resolution.fqnames, skip_owner_for=class_like
        )
        if dispatch_targets:
            target_list = sorted(dispatch_targets)
            t_placeholders = ", ".join("?" for _ in target_list)
            for row in conn.execute(
                f"""
                SELECT symbol_fqname, file_path, line, col, ref_kind
                FROM "references"
                WHERE symbol_fqname IN ({t_placeholders}){kind_sql}
                """,
                [*target_list, *kind_params],
            ):
                _rel, sources = dispatch_targets[row["symbol_fqname"]]
                attr_fq = sources[0] if len(sources) == 1 else None
                added = record_row(row, attr_fq=attr_fq, via=row["symbol_fqname"])
                if added and len(sources) > 1:
                    for src_fq in sources:
                        counts_by_fq[src_fq] = counts_by_fq.get(src_fq, 0) + 1

    receiver_fqnames: list[str] = []
    match_kind: str | None = None
    if not seen and resolution.definitions:
        leaf_map = ref_fqnames_by_leaf() if callable(ref_fqnames_by_leaf) else ref_fqnames_by_leaf
        receiver_fqnames = _receiver_reference_fqnames(
            conn,
            resolution.definitions,
            bare_name="." not in resolution.normalised,
            ref_fqnames_by_leaf=leaf_map,
        )
        if receiver_fqnames:
            r_placeholders = ", ".join("?" for _ in receiver_fqnames)
            for row in conn.execute(
                f"""
                SELECT symbol_fqname, file_path, line, col, ref_kind
                FROM "references"
                WHERE symbol_fqname IN ({r_placeholders}){kind_sql}
                """,
                [*receiver_fqnames, *kind_params],
            ):
                record_row(row, attr_fq=row["symbol_fqname"], match="name")
            if seen:
                match_kind = "name"

    all_rows = list(seen.values())
    if ambiguous:
        all_rows.sort(
            key=lambda r: (
                r["symbol_fqname"],
                r["file_path"],
                r["line"],
                r["col"],
                r["ref_kind"],
            )
        )
    else:
        all_rows.sort(
            key=lambda r: (
                r["file_path"],
                r["line"],
                r["col"],
                r["ref_kind"],
                r["symbol_fqname"],
            )
        )
    total = len(all_rows)
    references = all_rows[:limit]
    _attach_callers(conn, references)

    # The ambiguity header and JSON ``symbols`` describe the resolved definitions, not
    # the receiver text the index used as a reference key. Count a receiver keyed row
    # against the definition whose owner it names, when it names one.
    symbol_counts: list[dict[str, Any]] = []
    if ambiguous:
        attributed: set[str] = set()
        for fq in resolution.fqnames:
            count = counts_by_fq.get(fq, 0)
            for key in receiver_fqnames:
                if key not in attributed and _receiver_names_owner(key.rsplit(".", 1)[0], fq):
                    count += counts_by_fq.get(key, 0)
                    attributed.add(key)
            symbol_counts.append({"fqname": fq, "count": count})
    via = (
        _find_override_via(conn, resolution.fqnames, include_tests=include_tests)
        if total == 0 and resolution.definitions and not via_dispatch
        else []
    )
    return {
        "resolution": resolution,
        "kinds": kinds,
        "references": references,
        "total": total,
        "ambiguous": ambiguous,
        "symbols": symbol_counts,
        "via": via,
        "match": match_kind,
    }


def query_refs(
    conn: sqlite3.Connection,
    symbol: str,
    limit: int = DEFAULT_QUERY_LIMIT,
    *,
    include_tests: bool = False,
    kind: str | Sequence[str] | None = None,
    include_members: bool = True,
    via_dispatch: bool = False,
    repo_root: Path | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Return in-scope references to a symbol, capped at ``limit``, plus the total.

    Test files stay in ``index.db`` so ``def``/``refs`` remain traceable, but a
    ``refs`` query must respect the architecture scope: unless ``include_tests`` is
    set, a reference located in a test file is not returned or counted.
    """
    detail = _query_refs_detail(
        conn,
        symbol,
        limit=limit,
        include_tests=include_tests,
        kind=kind,
        include_members=include_members,
        via_dispatch=via_dispatch,
        repo_root=repo_root,
    )
    return detail["references"], detail["total"]


def query_file_symbols(
    conn: sqlite3.Connection, rel_path: str
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    file_row = conn.execute(
        "SELECT path, language, module, tier, line_count, fallback_reason "
        "FROM files WHERE path = ?",
        (rel_path,),
    ).fetchone()
    rows = conn.execute(
        f"{_SYMBOL_SELECT} WHERE file_path = ?{_SYMBOL_ORDER}", (rel_path,)
    ).fetchall()
    if file_row is None and not rows:
        raise QueryError(f"file not indexed: {rel_path}")
    file_dict = dict(file_row) if file_row is not None else {"path": rel_path}
    return file_dict, [_symbol_dict(row) for row in rows]


def _parse_kinds(kind: str | Sequence[str] | None, *, flag: str = "--kind") -> set[str] | None:
    """Parse ``kind``, naming ``flag`` (the caller's CLI option) when the value is empty."""
    if kind is None:
        return None
    raw_parts = kind.split(",") if isinstance(kind, str) else kind
    parsed = {str(part).strip().lower() for part in raw_parts if str(part).strip()}
    if not parsed:
        raise QueryError(f"{flag} requires at least one entrypoint kind")
    return parsed


def _entrypoint_matches_grep(entrypoint: dict[str, Any], needle: str) -> bool:
    return any(
        needle in (entrypoint[field] or "").lower()
        for field in ("route_or_trigger", "name", "symbol_fqname")
    )


def query_entrypoints(
    conn: sqlite3.Connection,
    module: str | None = None,
    *,
    include_tests: bool = False,
    limit: int = DEFAULT_QUERY_LIMIT,
    kind: str | Sequence[str] | None = None,
    grep: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Return in-scope entrypoints matching optional filters, capped at ``limit``, plus total."""
    if limit < 1:
        raise QueryError("--limit must be a positive integer")
    kinds = _parse_kinds(kind)
    needle = grep.lower() if grep is not None else None

    paths: list[str] | None = None
    if module is not None:
        paths = _resolve_module_paths(conn, module, include_tests)
        if not paths:
            raise QueryError(f"module not found: {module} (no indexed files in that module)")

    rows = list_entrypoints(
        conn,
        file_paths=paths,
        order_by="file_path, line, kind, name, id",
    )
    in_scope_rows = [r for r in rows if in_scope(r["file_path"], include_tests)]
    results: list[dict[str, Any]] = []
    total = 0
    for entry in _enrich_entrypoint_rows(conn, in_scope_rows):
        if kinds is not None and (entry["kind"] or "").lower() not in kinds:
            continue
        if needle is not None and not _entrypoint_matches_grep(entry, needle):
            continue
        total += 1
        if len(results) < limit:
            results.append(entry)
    return results, total


def query_units(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return every indexing unit's tier, fallback reason and captured message."""
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "units" not in tables:
        raise QueryError("index has no per-unit tier data; re-run 'arch-indexer index <repo>'")
    rows = conn.execute(
        "SELECT unit_id, language, tier, files_count, fallback_reason, message "
        "FROM units ORDER BY unit_id"
    ).fetchall()
    return [dict(row) for row in rows]


def query_module_summary(
    conn: sqlite3.Connection,
    module: str,
    *,
    include_tests: bool = False,
    section: str | None = None,
    limit: int = DEFAULT_QUERY_LIMIT,
) -> dict[str, Any]:
    """Return a bounded module summary by default, or one/all sections capped at ``limit``."""
    if section is not None and section not in _MODULE_SUMMARY_SECTIONS:
        raise QueryError(
            f"invalid section: {section} (expected one of {', '.join(_MODULE_SUMMARY_SECTIONS)})"
        )
    if limit < 1:
        raise QueryError("--limit must be a positive integer")

    paths = _resolve_module_paths(conn, module, include_tests)
    if not paths:
        raise QueryError(f"module not found: {module} (no indexed files in that module)")
    placeholders = ", ".join("?" for _ in paths)

    symbols_count = conn.execute(
        f"SELECT COUNT(*) FROM symbols WHERE file_path IN ({placeholders})",
        paths,
    ).fetchone()[0]
    entrypoints_count = count_entrypoints_in_files(conn, paths)
    counts = {
        "files": len(paths),
        "symbols": symbols_count,
        "entrypoints": entrypoints_count,
    }

    def fetch_files(order_by: str, row_limit: int) -> list[dict[str, Any]]:
        return [
            dict(row)
            for row in conn.execute(
                f"SELECT path, language, module, tier, line_count, fallback_reason "
                f"FROM files WHERE path IN ({placeholders}) ORDER BY {order_by} LIMIT ?",
                [*paths, row_limit],
            ).fetchall()
        ]

    def fetch_symbols(row_limit: int) -> list[dict[str, Any]]:
        return [
            _symbol_dict(row)
            for row in conn.execute(
                f"{_SYMBOL_SELECT} WHERE file_path IN ({placeholders}){_SYMBOL_ORDER} LIMIT ?",
                [*paths, row_limit],
            ).fetchall()
        ]

    def fetch_entrypoints(row_limit: int) -> list[dict[str, Any]]:
        rows = list_entrypoints(
            conn,
            file_paths=paths,
            order_by="file_path, line, kind, name, id",
        )[:row_limit]
        return _enrich_entrypoint_rows(conn, rows)

    if section is None:
        symbols_by_kind = {
            row["kind"]: row["cnt"]
            for row in conn.execute(
                f"SELECT kind, COUNT(*) AS cnt FROM symbols "
                f"WHERE file_path IN ({placeholders}) GROUP BY kind ORDER BY kind",
                paths,
            ).fetchall()
        }
        return {
            "module": module,
            "section": "summary",
            "counts": counts,
            "symbols_by_kind": symbols_by_kind,
            "files": fetch_files("line_count DESC, path ASC", DEFAULT_MODULE_SUMMARY_CAP),
            "entrypoints": fetch_entrypoints(DEFAULT_MODULE_SUMMARY_CAP),
        }

    if section == "files":
        return {
            "module": module,
            "section": "files",
            "counts": counts,
            "files": fetch_files("path", limit),
        }
    if section == "symbols":
        return {
            "module": module,
            "section": "symbols",
            "counts": counts,
            "symbols": fetch_symbols(limit),
        }
    if section == "entrypoints":
        return {
            "module": module,
            "section": "entrypoints",
            "counts": counts,
            "entrypoints": fetch_entrypoints(limit),
        }
    return {
        "module": module,
        "section": "all",
        "counts": counts,
        "files": fetch_files("path", limit),
        "symbols": fetch_symbols(limit),
        "entrypoints": fetch_entrypoints(limit),
    }


def _normalize_entrypoint_id(entrypoint_id: str) -> int:
    raw = str(entrypoint_id).strip()
    try:
        return int(raw)
    except ValueError as exc:
        raise QueryError(
            f"invalid entrypoint id: {entrypoint_id} "
            "(expected a numeric id from 'arch-indexer query <repo> entrypoints')"
        ) from exc


def _resolve_entrypoint(
    conn: sqlite3.Connection, entrypoint_id: str, *, include_tests: bool = False
) -> dict[str, Any]:
    ep_id = _normalize_entrypoint_id(entrypoint_id)
    row = get_entrypoint(conn, ep_id)
    if row is None or not in_scope(row["file_path"], include_tests):
        raise QueryError(
            f"entrypoint not found: {entrypoint_id} (see 'arch-indexer query <repo> entrypoints')"
        )
    return _enrich_entrypoint_rows(conn, [row])[0]


def _resolve_root_symbol(
    conn: sqlite3.Connection, entrypoint: dict[str, Any]
) -> dict[str, Any] | None:
    """Find the symbol to start a trace from: the entrypoint symbol or its enclosing one.

    ``flow_trace`` falls back to ``synthetic_symbols`` for ``main``/``cli``/``route-literal``
    entrypoints without exposing synthetic rows through ``query def`` or ``query file-symbols``.
    """
    fqname = entrypoint["symbol_fqname"]
    if fqname:
        row = conn.execute(
            f"{_SYMBOL_SELECT} WHERE fqname = ?{_SYMBOL_ORDER} LIMIT 1", (fqname,)
        ).fetchone()
        if row is not None:
            return _symbol_dict(row)

    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    has_synth = "synthetic_symbols" in tables

    if entrypoint["kind"] in _MODULE_SCOPE_ENTRYPOINT_KINDS:
        if not has_synth:
            return None
        if fqname:
            srow = conn.execute(
                "SELECT fqname, fqname AS name, kind, file_path, start_line, end_line "
                "FROM synthetic_symbols WHERE fqname = ? ORDER BY start_line LIMIT 1",
                (fqname,),
            ).fetchone()
            if srow is not None:
                return {**dict(srow), "visibility": "public"}
        srow = conn.execute(
            "SELECT fqname, fqname AS name, kind, file_path, start_line, end_line "
            "FROM synthetic_symbols WHERE file_path = ? AND start_line <= ? AND end_line >= ? "
            "ORDER BY CASE WHEN kind = 'block' THEN 0 ELSE 1 END, (end_line - start_line) ASC "
            "LIMIT 1",
            (entrypoint["file_path"], entrypoint["line"], entrypoint["line"]),
        ).fetchone()
        return {**dict(srow), "visibility": "public"} if srow is not None else None

    if has_synth and fqname:
        srow = conn.execute(
            "SELECT fqname, fqname AS name, kind, file_path, start_line, end_line "
            "FROM synthetic_symbols WHERE fqname = ? AND kind = 'block' "
            "ORDER BY start_line LIMIT 1",
            (fqname,),
        ).fetchone()
        if srow is not None:
            return {**dict(srow), "visibility": "public"}

    kind_placeholders = ", ".join("?" for _ in CALLER_SYMBOL_KINDS)
    sym_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT fqname, name, kind, file_path, start_line, end_line, start_col, end_col, "
            f"visibility FROM symbols WHERE file_path = ? "
            f"AND kind IN ({kind_placeholders}){_SYMBOL_ORDER}",
            (entrypoint["file_path"], *CALLER_SYMBOL_KINDS),
        ).fetchall()
    ]
    synth_rows: list[dict[str, Any]] = []
    if has_synth:
        synth_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT fqname, fqname AS name, kind, file_path, start_line, end_line, "
                "start_col, end_col FROM synthetic_symbols "
                "WHERE file_path = ? AND kind = 'block' ORDER BY start_line, fqname",
                (entrypoint["file_path"],),
            ).fetchall()
        ]
    callers_by_file = build_caller_index(sym_rows, synth_rows, include_variables=True)
    best = resolve_enclosing_symbol(callers_by_file, entrypoint["file_path"], entrypoint["line"])
    if best is not None:
        return {
            "fqname": best["fqname"],
            "name": best["name"],
            "kind": best["kind"],
            "file_path": best["file_path"],
            "start_line": best["start_line"],
            "end_line": best["end_line"],
            "visibility": "public" if best.get("synthetic") else best["visibility"],
        }

    row = conn.execute(
        f"""
        {_SYMBOL_SELECT}
        WHERE file_path = ? AND start_line <= ? AND end_line >= ?
        ORDER BY (end_line - start_line) ASC, start_line DESC, fqname ASC
        LIMIT 1
        """,
        (entrypoint["file_path"], entrypoint["line"], entrypoint["line"]),
    ).fetchone()
    if row is not None:
        return _symbol_dict(row)
    return None


def _call_adjacency(
    conn: sqlite3.Connection,
    *,
    include_tests: bool = False,
    fanout_cap: int | None = None,
    repo: str | Path | None = None,
) -> dict[str, list[dict[str, Any]]]:
    cg = build_call_graph(
        conn,
        include_tests=include_tests,
        fanout_cap=fanout_cap,
        repo=repo,
    )
    return {
        caller: [
            {
                "callee": edge.callee,
                "file": edge.file,
                "line": edge.line,
                "sink": edge.sink,
            }
            for edge in edges
        ]
        for caller, edges in cg.forward.items()
    }


def flow_trace(
    conn: sqlite3.Connection,
    entrypoint_id: str,
    depth: int = DEFAULT_FLOW_DEPTH,
    *,
    include_tests: bool = False,
    fanout_cap: int | None = None,
    repo: str | Path | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Breadth-first call trace from an entrypoint, marking known sinks.

    Test files are outside the default scope, so an entrypoint or call edge located in
    a test file is skipped unless ``include_tests`` is set.
    """
    entrypoint = _resolve_entrypoint(conn, entrypoint_id, include_tests=include_tests)
    root = _resolve_root_symbol(conn, entrypoint)
    if root is None:
        raise QueryError(
            f"entrypoint has no traceable symbol: {entrypoint_id} "
            "(no indexed symbol defines or encloses that entrypoint)"
        )

    adjacency = _call_adjacency(conn, include_tests=include_tests, fanout_cap=fanout_cap, repo=repo)
    steps: list[dict[str, Any]] = [
        {
            "depth": 0,
            "caller": None,
            "callee": root["fqname"],
            "file": root["file_path"],
            "line": root["start_line"],
            "sink": None,
        }
    ]
    visited = {root["fqname"]}
    seen_edges: set[tuple[str, str, str, int]] = set()
    queue: deque[tuple[str, int]] = deque([(root["fqname"], 0)])

    while queue:
        current, current_depth = queue.popleft()
        if current_depth >= depth:
            continue
        for edge in adjacency.get(current, ()):
            callee = edge["callee"]
            edge_key = (current, callee, edge["file"], edge["line"])
            if edge_key in seen_edges:
                continue
            seen_edges.add(edge_key)
            steps.append(
                {
                    "depth": current_depth + 1,
                    "caller": current,
                    "callee": callee,
                    "file": edge["file"],
                    "line": edge["line"],
                    "sink": edge["sink"],
                }
            )
            # Expand each symbol once; sinks are terminal so the trace stops there.
            if callee not in visited and edge["sink"] is None:
                visited.add(callee)
                queue.append((callee, current_depth + 1))

    return entrypoint, root, steps


def _print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _print_symbol_row(symbol: dict[str, Any]) -> None:
    print(f"{symbol['file_path']}:{symbol['start_line']} {symbol['kind']} {symbol['fqname']}")


def _print_entrypoint_row(entrypoint: dict[str, Any]) -> None:
    method = entrypoint["method"] or "-"
    symbol = entrypoint["symbol_fqname"] or "-"
    parts = [
        f"{entrypoint['file_path']}:{entrypoint['line']}",
        entrypoint["kind"],
        method,
        entrypoint["route_or_trigger"],
        symbol,
        f"id={entrypoint['id']}",
    ]
    if entrypoint["login_status"] == AUTH_STATUS_PROTECTED and entrypoint["auth_symbols"]:
        parts.append(f"auth={','.join(str(a) for a in entrypoint['auth_symbols'])}")
    if entrypoint.get("confidence") == "partial":
        parts.append("confidence=partial(beginning=unknown)")
    if entrypoint["symbol_line"] != entrypoint["line"]:
        parts.append(f"symbol_line={entrypoint['symbol_line']}")
    print(" ".join(parts))


def _emit_truncation_warning(
    returned: int,
    total: int,
    noun: str,
    hint: str = "raise --limit to see more",
) -> bool:
    truncated = total > returned
    if truncated:
        sys.stderr.write(f"Warning: showing {returned} of {total} {noun}; {hint}\n")
    return truncated


def staleness_warning(conn: sqlite3.Connection, repo_root: Path | None) -> str | None:
    """Return a warning message when ``repo_root`` HEAD differs from ``created_at_commit``."""
    if repo_root is None:
        return None
    try:
        row = conn.execute("SELECT value FROM meta WHERE key = 'created_at_commit'").fetchone()
    except sqlite3.DatabaseError:
        return None
    indexed_commit = (row[0] or "").strip() if row is not None else ""
    if not indexed_commit:
        return None
    head_commit = git_head(repo_root)
    if not head_commit or head_commit == indexed_commit:
        return None
    return (
        f"index is stale (indexed at {indexed_commit}, HEAD is {head_commit}); "
        "re-run arch-indexer index"
    )


def _print_file_row(file_dict: dict[str, Any]) -> None:
    print(f"{file_dict['path']}:1 {file_dict['language']} {file_dict['tier']}")


def _print_module_summary_text(summary: dict[str, Any]) -> None:
    counts = summary["counts"]
    print(
        f"# module {summary['module']} files={counts['files']} "
        f"symbols={counts['symbols']} entrypoints={counts['entrypoints']}"
    )
    if summary.get("symbols_by_kind"):
        kinds_text = " ".join(
            f"{kind_name}={cnt}" for kind_name, cnt in summary["symbols_by_kind"].items()
        )
        print(f"# symbols-by-kind {kinds_text}")
    printers = {
        "files": _print_file_row,
        "symbols": _print_symbol_row,
        "entrypoints": _print_entrypoint_row,
    }
    for sec_name, printer in printers.items():
        for row in summary.get(sec_name, ()):
            printer(row)


def _handle_module_summary(
    summary: dict[str, Any], *, section: str | None, limit: int, as_json: bool
) -> None:
    counts = summary["counts"]
    if section is None:
        if as_json:
            _print_json(summary)
        else:
            _print_module_summary_text(summary)
        return

    if section in ("files", "symbols", "entrypoints"):
        rows = summary[section]
        total = counts[section]
        truncated = _emit_truncation_warning(len(rows), total, section)
        if as_json:
            _print_json(
                {
                    "module": summary["module"],
                    "section": section,
                    "count": total,
                    "returned": len(rows),
                    "limit": limit,
                    "truncated": truncated,
                    section: rows,
                }
            )
        else:
            _print_module_summary_text(summary)
        return

    truncated = False
    for sec_name in ("files", "symbols", "entrypoints"):
        if _emit_truncation_warning(len(summary[sec_name]), counts[sec_name], sec_name):
            truncated = True
    if as_json:
        _print_json(
            {
                "module": summary["module"],
                "section": "all",
                "counts": counts,
                "returned": {
                    sec_name: len(summary[sec_name])
                    for sec_name in ("files", "symbols", "entrypoints")
                },
                "limit": limit,
                "truncated": truncated,
                "files": summary["files"],
                "symbols": summary["symbols"],
                "entrypoints": summary["entrypoints"],
            }
        )
    else:
        _print_module_summary_text(summary)


def _rebase_rel_path(rel_path: str, resolved_root: Path) -> str | None:
    """Re-base a cwd-relative path to ``resolved_root`` when cwd is below ``resolved_root``."""
    given = Path(rel_path)
    if given.is_absolute():
        return None
    cwd_real = Path(os.path.realpath(Path.cwd()))
    if not cwd_real.is_relative_to(resolved_root):
        return None
    candidate = Path(os.path.realpath(cwd_real / given))
    if not candidate.is_relative_to(resolved_root):
        return None
    rebased = candidate.relative_to(resolved_root).as_posix()
    if rebased in (".", rel_path):
        return None
    return rebased


def _query_file_symbols_for_root(
    conn: sqlite3.Connection, rel_path: str, resolved_root: Path
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    try:
        return query_file_symbols(conn, rel_path)
    except QueryError:
        rebased = _rebase_rel_path(rel_path, resolved_root)
        if rebased is not None:
            try:
                return query_file_symbols(conn, rebased)
            except QueryError:
                pass
        raise


def run_query(
    repo: str | Path,
    action: str,
    *,
    symbol: str | None = None,
    rel_path: str | None = None,
    module: str | None = None,
    entrypoint_id: str | None = None,
    limit: int = DEFAULT_QUERY_LIMIT,
    depth: int = DEFAULT_FLOW_DEPTH,
    max_depth: int = DEFAULT_REACH_MAX_DEPTH,
    max_chains: int = DEFAULT_REACH_MAX_CHAINS,
    kind: str | Sequence[str] | None = None,
    kinds: str | Sequence[str] | None = None,
    grep: str | None = None,
    section: str | None = None,
    as_json: bool = False,
    include_tests: bool = False,
    include_members: bool = True,
    via_dispatch: bool = False,
    cache_dir: str | Path | None = None,
    max_tokens: int = 2000,
    focus: str | None = None,
    docs_dir: str = "docs",
    query_text: str | None = None,
) -> int:
    """Execute one query action, print its result, and return a process exit code."""
    if limit < 1:
        raise QueryError("--limit must be a positive integer")
    if depth < 0:
        raise QueryError("--depth must be zero or a positive integer")
    if max_depth < 0:
        raise QueryError("--max-depth must be zero or a positive integer")
    if max_chains < 1:
        raise QueryError("--max-chains must be a positive integer")

    conn, resolved_root = _open_index(repo, cache_dir)
    try:
        if action == "def":
            try:
                definitions = query_def(conn, symbol or "", repo_root=resolved_root)
            except SymbolNotFoundError as exc:
                if as_json:
                    _print_json(
                        {
                            "error": "symbol_not_found",
                            "query": exc.query,
                            "normalised": exc.normalised,
                            "suggestions": exc.suggestions,
                        }
                    )
                    return 1
                raise
            if as_json:
                defs_out = [dict(d) for d in definitions]
                payload_def: dict[str, Any] = {
                    "query": symbol,
                    "count": len(defs_out),
                    "definitions": defs_out,
                }
                annotate_def_proof(conn, defs_out, payload_def)
                _print_json(payload_def)
            else:
                for definition in definitions:
                    _print_symbol_row(definition)
            return 0

        if action == "refs":
            try:
                detail = _query_refs_detail(
                    conn,
                    symbol or "",
                    limit=limit,
                    include_tests=include_tests,
                    kind=kind,
                    include_members=include_members,
                    via_dispatch=via_dispatch,
                    repo_root=resolved_root,
                )
            except SymbolNotFoundError as exc:
                if as_json:
                    _print_json(
                        {
                            "error": "symbol_not_found",
                            "query": exc.query,
                            "normalised": exc.normalised,
                            "suggestions": exc.suggestions,
                        }
                    )
                    return 1
                raise
            references = detail["references"]
            total = detail["total"]
            ambiguous = detail["ambiguous"]
            symbol_counts = detail["symbols"]
            via = detail["via"]
            resolution = detail["resolution"]
            stale = staleness_warning(conn, resolved_root)
            warnings = [stale] if stale else []
            if not as_json:
                for w in warnings:
                    sys.stderr.write(f"Warning: {w}\n")
            truncated = _emit_truncation_warning(len(references), total, "references")
            if as_json:
                payload: dict[str, Any] = {
                    "query": symbol,
                    "kinds": detail["kinds"],
                    "count": total,
                    "returned": len(references),
                    "limit": limit,
                    "truncated": truncated,
                    "references": references,
                }
                if warnings:
                    payload["warnings"] = warnings
                if detail["match"]:
                    payload["match"] = detail["match"]
                if ambiguous:
                    payload["ambiguous"] = True
                    payload["symbols"] = symbol_counts
                annotate_edge_proofs(
                    conn,
                    references,
                    payload,
                    file_key="file_path",
                    callee_key="symbol_fqname",
                    kind_keys=("edge_kind", "ref_kind"),
                )
                if total == 0 and via:
                    payload["via"] = via
                _print_json(payload)
            else:
                if total == 0:
                    fq_label = ", ".join(resolution.fqnames)
                    print(f"# 0 references to {fq_label}")
                    for item in via:
                        print(
                            f"# overrides {item['fqname']} ({item['count']} references) "
                            f"— query refs {item['fqname']} to see callers"
                        )
                else:
                    if detail["match"]:
                        print("# matched by name (receiver unresolved in Tier-2 index)")
                    if ambiguous:
                        bare_name = resolution.normalised.rsplit(".", 1)[-1]
                        if "." in resolution.normalised:
                            print(
                                f"# {total} refs across {len(symbol_counts)} symbols "
                                f"matching {resolution.normalised}; narrow with full fqname"
                            )
                        else:
                            print(
                                f"# {total} refs across {len(symbol_counts)} symbols "
                                f"named {bare_name}; narrow with Owner.{bare_name}"
                            )
                    for ref in references:
                        caller = ref["caller"] or "?"
                        line = (
                            f"{ref['file_path']}:{ref['line']} "
                            f"{ref['ref_kind']} {ref['symbol_fqname']} <- {caller}"
                        )
                        if ref.get("member"):
                            line += f" [member: {ref['member']}]"
                        if ref.get("via"):
                            line += f" [via: {ref['via']}]"
                        print(line)
            return 0

        if action == "file-symbols":
            file_dict, symbols = _query_file_symbols_for_root(conn, rel_path or "", resolved_root)
            if as_json:
                _print_json({"file": file_dict, "count": len(symbols), "symbols": symbols})
            else:
                for item in symbols:
                    _print_symbol_row(item)
            return 0

        if action == "entrypoints":
            entrypoints, total = query_entrypoints(
                conn,
                module,
                include_tests=include_tests,
                limit=limit,
                kind=kind,
                grep=grep,
            )
            truncated = _emit_truncation_warning(
                len(entrypoints),
                total,
                "entrypoints",
                "raise --limit or filter with --kind/--grep",
            )
            if as_json:
                _print_json(
                    {
                        "module": module,
                        "count": total,
                        "returned": len(entrypoints),
                        "limit": limit,
                        "truncated": truncated,
                        "entrypoints": entrypoints,
                    }
                )
            else:
                for entrypoint in entrypoints:
                    _print_entrypoint_row(entrypoint)
            return 0

        if action == "module-summary":
            summary = query_module_summary(
                conn,
                module or "",
                include_tests=include_tests,
                section=section,
                limit=limit,
            )
            _handle_module_summary(summary, section=section, limit=limit, as_json=as_json)
            return 0

        if action == "units":
            units = query_units(conn)
            if as_json:
                _print_json({"count": len(units), "units": units})
            else:
                for unit in units:
                    line = f"{unit['unit_id']} {unit['files_count']} files [{unit['tier']}"
                    if unit["fallback_reason"]:
                        line += f": {unit['fallback_reason']}"
                    line += "]"
                    if unit["message"]:
                        line += f" — {unit['message']}"
                    print(line)
            return 0

        if action == "flow-trace":
            entrypoint, root, steps = flow_trace(
                conn,
                entrypoint_id or "",
                depth=depth,
                include_tests=include_tests,
                repo=repo,
            )
            if as_json:
                _print_json(
                    {
                        "entrypoint": entrypoint,
                        "root_symbol": root,
                        "depth": depth,
                        "count": len(steps),
                        "steps": steps,
                    }
                )
            else:
                for step in steps:
                    sink = f"[{step['sink']}] " if step["sink"] else ""
                    if step["caller"] is None:
                        print(f"0 {step['file']}:{step['line']} {sink}{step['callee']}")
                    else:
                        print(
                            f"{step['depth']} {step['file']}:{step['line']} "
                            f"{sink}{step['caller']} -> {step['callee']}"
                        )
            return 0

        if action == "reach":
            from arch_indexer.reach import format_reach_lines, query_reach

            try:
                result = query_reach(
                    conn,
                    symbol or "",
                    max_depth=max_depth,
                    max_chains=max_chains,
                    kinds=kinds,
                    include_tests=include_tests,
                    repo=resolved_root,
                )
            except SymbolNotFoundError as exc:
                if as_json:
                    _print_json(
                        {
                            "error": "symbol_not_found",
                            "query": exc.query,
                            "normalised": exc.normalised,
                            "suggestions": exc.suggestions,
                        }
                    )
                    return 1
                raise
            if not as_json:
                for w in result.get("warnings", []):
                    sys.stderr.write(f"Warning: {w}\n")
            truncated = _emit_truncation_warning(
                result["returned"],
                result["count"],
                "chains",
                "raise --max-chains to see more",
            )
            result["truncated"] = truncated
            if as_json:
                _print_json(result)
            else:
                for line in format_reach_lines(result):
                    print(line)
            return 0

        if action == "arch-map":
            from arch_indexer.arch_map import build_arch_map
            from arch_indexer.core.graph_io import load_graph

            docs_root = Path(docs_dir)
            if not docs_root.is_absolute():
                docs_root = resolved_root / docs_root
            graph: dict[str, Any] = {}
            graph_path = docs_root / "graph.json"
            if graph_path.is_file():
                try:
                    graph = load_graph(graph_path)
                except (OSError, json.JSONDecodeError):
                    graph = {}
            overview: dict[str, Any] = {}
            ov_path = docs_root / "arch" / "overview.json"
            if ov_path.is_file():
                try:
                    overview = load_graph(ov_path)
                except (OSError, json.JSONDecodeError):
                    overview = {}
            result = build_arch_map(
                conn,
                repo_root=resolved_root,
                graph=graph,
                overview=overview,
                max_tokens=max_tokens,
                focus=focus,
                include_tests=include_tests,
            )
            if as_json:
                _print_json(result)
            else:
                print(result["map_text"])
            return 0

        if action == "search":
            from arch_indexer.search import search_code

            try:
                payload = search_code(
                    conn,
                    query_text or "",
                    limit=limit,
                    kind=kind,
                    include_tests=include_tests,
                )
            except (ValueError, RuntimeError) as exc:
                raise QueryError(str(exc)) from exc
            stale = staleness_warning(conn, resolved_root)
            if stale:
                payload["staleness_warning"] = stale
            if as_json:
                _print_json(payload)
            else:
                if stale:
                    sys.stderr.write(f"Warning: {stale}\n")
                for item in payload["results"]:
                    label = item["fqname"] or item["symbol"] or item["kind"]
                    snip = item["snippet"]
                    if snip:
                        print(f"{item['location']}\t{item['kind']}\t{label}\t{snip}")
                    else:
                        print(f"{item['location']}\t{item['kind']}\t{label}")
            return 0
    finally:
        conn.close()

    raise QueryError(f"unknown query action: {action}")
