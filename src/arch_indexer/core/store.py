from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from arch_indexer.core.rule_engine import ScopeOptions

from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.module_identity import REVERSE_DOMAIN_TLDS
from arch_indexer.core.source_scope import in_scope
from arch_indexer.core.version import __version__

UNRESOLVED_PREFIX_SPLIT_RE = re.compile(r"[./#@]")

SCHEMA_MAJOR: int = 2
SCHEMA_VERSION: str = "2.2"


def _repo_namespaces(modules: Iterable[str], fqnames: Iterable[str]) -> set[str]:
    """Every package/module prefix that belongs to the indexed repository."""
    namespaces: set[str] = set()
    for module in modules:
        parts = [part for part in UNRESOLVED_PREFIX_SPLIT_RE.split(str(module)) if part]
        start = 2 if len(parts) > 1 and parts[0].lower() in REVERSE_DOMAIN_TLDS else 1
        for size in range(start, len(parts) + 1):
            namespaces.add(".".join(parts[:size]))
            namespaces.add("/".join(parts[:size]))
    for fqname in fqnames:
        if fqname:
            namespaces.add(str(fqname))
    return namespaces


def is_repo_internal_symbol(
    raw_symbol: str,
    namespaces: set[str],
) -> bool:
    """Whether an unresolved reference names a package or symbol owned by the repository.

    A reference is external when its root package belongs to a third-party library
    (``java.util``, ``org.springframework``); it is in-repo when the referenced name,
    its parent symbol, or one of its package prefixes matches an indexed module or
    symbol fqname. Relative imports (``./x``, ``../x``, ``.``, ``..``) are always
    in-repo. Only the in-repo class signals a defect in the index.
    """
    symbol = str(raw_symbol).strip()
    if not symbol:
        return False
    if symbol in (".", "..") or symbol.startswith(("./", "../")):
        return True
    if symbol in namespaces:
        return True
    parent = symbol.rsplit(".", 1)[0]
    if parent != symbol and parent in namespaces:
        return True
    parts = [part for part in UNRESOLVED_PREFIX_SPLIT_RE.split(symbol) if part]
    for size in range(len(parts) - 1, 0, -1):
        if ".".join(parts[:size]) in namespaces or "/".join(parts[:size]) in namespaces:
            return True
    return False


def split_unresolved_refs(
    raw_symbols: Iterable[str],
    modules: Iterable[str],
    fqnames: Iterable[str],
) -> tuple[int, int]:
    """Count unresolved references as ``(external, in_repo)``."""
    namespaces = _repo_namespaces(modules, fqnames)
    external = 0
    in_repo = 0
    for raw_symbol in raw_symbols:
        if is_repo_internal_symbol(raw_symbol, namespaces):
            in_repo += 1
        else:
            external += 1
    return external, in_repo


@dataclass(frozen=True)
class TableSpec:
    """Registry entry defining how an index table is purged and deterministically upserted."""

    name: str
    file_column: str | None = None
    unit_column: str | None = None
    columns: tuple[str, ...] = ()
    required_columns: frozenset[str] = frozenset()
    upsert_mode: str = "insert"
    sort_key: Callable[[dict[str, Any]], Any] | None = None


TABLE_REGISTRY: dict[str, TableSpec] = {
    "files": TableSpec(
        name="files",
        file_column="path",
        unit_column="unit_id",
        columns=(
            "path",
            "language",
            "sha256",
            "line_count",
            "module",
            "tier",
            "fallback_reason",
            "unit_id",
            "ecosystem",
            "api_hash",
        ),
        required_columns=frozenset({"path", "language", "sha256", "line_count", "module", "tier"}),
        upsert_mode="replace",
        sort_key=lambda f: f["path"],
    ),
    "symbols": TableSpec(
        name="symbols",
        file_column="file_path",
        columns=(
            "fqname",
            "name",
            "kind",
            "file_path",
            "start_line",
            "end_line",
            "body_sha256",
            "visibility",
            "decorators_json",
            "start_col",
            "end_col",
            "docstring",
        ),
        required_columns=frozenset(
            {"fqname", "name", "kind", "file_path", "start_line", "end_line", "body_sha256"}
        ),
        upsert_mode="insert",
        sort_key=lambda s: (s["file_path"], s["start_line"], s["end_line"], s["fqname"]),
    ),
    "references": TableSpec(
        name="references",
        file_column="file_path",
        columns=("symbol_fqname", "file_path", "line", "col", "ref_kind", "ref_role"),
        required_columns=frozenset({"symbol_fqname", "file_path", "line", "col", "ref_kind"}),
        upsert_mode="insert",
        sort_key=lambda r: (
            r["file_path"],
            r["line"],
            r["col"],
            r["symbol_fqname"],
            r["ref_kind"],
        ),
    ),
    "entrypoints": TableSpec(
        name="entrypoints",
        file_column="file_path",
        columns=(
            "kind",
            "name",
            "method",
            "route_or_trigger",
            "file_path",
            "line",
            "symbol_fqname",
            "auth_symbols_json",
            "col",
            "block_end_line",
            "confidence",
            "rule_id",
            "auth_status",
            "auth_status_reason",
            "auth_evidence",
        ),
        required_columns=frozenset({"kind", "name", "route_or_trigger", "file_path", "line"}),
        upsert_mode="insert",
        sort_key=lambda e: (e["file_path"], e["line"], e["kind"], e["name"]),
    ),
    "infra_artifacts": TableSpec(
        name="infra_artifacts",
        file_column="file_path",
        columns=("kind", "file_path", "line", "summary_json"),
        required_columns=frozenset({"kind", "file_path", "line", "summary_json"}),
        upsert_mode="insert",
        sort_key=lambda a: (a["file_path"], a["line"], a["kind"]),
    ),
    "unresolved_refs": TableSpec(
        name="unresolved_refs",
        file_column="file_path",
        columns=(
            "file_path",
            "line",
            "raw_symbol",
            "language",
            "ref_kind",
            "ref_role",
            "boundary_symbol",
        ),
        required_columns=frozenset({"file_path", "line", "raw_symbol", "language"}),
        upsert_mode="insert",
        sort_key=lambda u: (
            u["file_path"],
            u["line"],
            u["raw_symbol"],
            u.get("ref_kind") or "",
        ),
    ),
    "symbol_relations": TableSpec(
        name="symbol_relations",
        file_column="file_path",
        columns=("source_fqname", "target_fqname", "kind", "file_path", "line", "tier"),
        required_columns=frozenset(
            {"source_fqname", "target_fqname", "kind", "file_path", "line", "tier"}
        ),
        upsert_mode="replace",
        sort_key=lambda r: (
            r["file_path"],
            r["line"],
            r["source_fqname"],
            r["target_fqname"],
            r["kind"],
        ),
    ),
    "resources": TableSpec(
        name="resources",
        file_column="file_path",
        columns=("id", "kind", "value", "role", "symbol_fqname", "file_path", "line", "rule_id"),
        required_columns=frozenset({"id", "kind", "value", "role", "file_path", "line"}),
        upsert_mode="insert",
        sort_key=lambda r: (
            r["id"],
            r["role"],
            r["file_path"],
            r["line"],
            r.get("symbol_fqname") or "",
        ),
    ),
    "facts": TableSpec(
        name="facts",
        file_column="file_path",
        columns=(
            "kind",
            "file_path",
            "line",
            "col",
            "end_line",
            "enclosing_fqname",
            "name_text",
            "name_fqname",
            "receiver_text",
            "args_json",
            "extra_json",
        ),
        required_columns=frozenset({"kind", "file_path", "line"}),
        upsert_mode="insert",
        sort_key=lambda f: (
            f["file_path"],
            f["line"],
            f.get("col") or 0,
            f["kind"],
            f.get("name_text") or "",
        ),
    ),
    "synthetic_symbols": TableSpec(
        name="synthetic_symbols",
        file_column="file_path",
        columns=(
            "fqname",
            "kind",
            "file_path",
            "start_line",
            "start_col",
            "end_line",
            "end_col",
        ),
        required_columns=frozenset({"fqname", "kind", "file_path", "start_line", "end_line"}),
        upsert_mode="insert",
        sort_key=lambda s: (s["file_path"], s["start_line"], s.get("start_col") or 0, s["fqname"]),
    ),
    "units": TableSpec(
        name="units",
        unit_column="unit_id",
        columns=(
            "unit_id",
            "language",
            "tier",
            "files_count",
            "fallback_reason",
            "message",
            "manifest_sha256",
            "files_sha256",
            "indexed_at_commit",
        ),
        required_columns=frozenset({"unit_id", "language", "tier", "files_count"}),
        upsert_mode="replace",
        sort_key=lambda u: u["unit_id"],
    ),
    "dataflow_edges": TableSpec(
        name="dataflow_edges",
        file_column="source_file",
        columns=(
            "id",
            "tool",
            "tool_version",
            "rule_id",
            "entry_id",
            "source_fqname",
            "source_file",
            "source_line",
            "sink_fqname",
            "sink_file",
            "sink_line",
            "sink_boundary_id",
            "path_json",
            "payload_hint",
            "sarif_fingerprint",
        ),
        required_columns=frozenset(
            {
                "id",
                "tool",
                "tool_version",
                "rule_id",
                "entry_id",
                "source_fqname",
                "source_file",
                "source_line",
                "sink_file",
                "sink_line",
                "sink_boundary_id",
                "path_json",
            }
        ),
        upsert_mode="replace",
        sort_key=lambda d: (
            d["entry_id"],
            d["source_file"],
            d["source_line"],
            d["sink_file"],
            d["sink_line"],
            d["sink_boundary_id"],
            d["id"],
        ),
    ),
    "call_edges": TableSpec(
        name="call_edges",
        file_column="file_path",
        columns=("caller_fqname", "callee_fqname", "file_path", "line", "edge_kind"),
        required_columns=frozenset({"caller_fqname", "callee_fqname", "file_path", "line"}),
        upsert_mode="insert",
        sort_key=lambda e: (e["file_path"], e["line"]),
    ),
    "symbol_roles": TableSpec(
        name="symbol_roles",
        columns=("fqname", "role", "reason"),
        required_columns=frozenset({"fqname", "role", "reason"}),
        upsert_mode="replace",
        sort_key=lambda r: r["fqname"],
    ),
}


SUPERSEDED_ENTRYPOINTS_META_KEY = "superseded_entrypoints_json"


def _load_superseded_entrypoints(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Read handlerless plugin entrypoints stashed in ``meta`` when a route source upgraded them."""
    row = conn.execute(
        "SELECT value FROM meta WHERE key = ?", (SUPERSEDED_ENTRYPOINTS_META_KEY,)
    ).fetchone()
    if row is None or not row[0]:
        return []
    return [dict(item) for item in json.loads(row[0])]


def _save_superseded_entrypoints(conn: sqlite3.Connection, rows: list[dict[str, Any]]) -> None:
    """Persist (or clear, when empty) the superseded-entrypoint stash in ``meta``."""
    if rows:
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
            (SUPERSEDED_ENTRYPOINTS_META_KEY, json.dumps(rows, sort_keys=True)),
        )
    else:
        conn.execute("DELETE FROM meta WHERE key = ?", (SUPERSEDED_ENTRYPOINTS_META_KEY,))


def stash_superseded_entrypoints(conn: sqlite3.Connection, row_ids: list[int]) -> None:
    """Move plugin entrypoint rows ``row_ids`` (non-recomputed rule ids) into the ``meta`` stash.

    Must be called inside the caller's transaction, before the rows are deleted, so
    :meth:`IndexStore.purge_rule_entrypoints` can restore them on the next incremental run.
    """
    cols = TABLE_REGISTRY["entrypoints"].columns
    col_sql = ", ".join(cols)
    stashed = _load_superseded_entrypoints(conn)
    for rid in row_ids:
        row = conn.execute(
            f"SELECT {col_sql} FROM entrypoints "
            "WHERE id = ? AND (rule_id IS NULL OR rule_id LIKE 'scip:%')",
            (rid,),
        ).fetchone()
        if row is not None:
            stashed.append(dict(zip(cols, tuple(row), strict=True)))
    _save_superseded_entrypoints(conn, stashed)


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY,
    language TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    line_count INTEGER NOT NULL,
    module TEXT NOT NULL,
    tier TEXT NOT NULL,
    fallback_reason TEXT,
    unit_id TEXT,
    ecosystem TEXT,
    api_hash TEXT
);

CREATE TABLE IF NOT EXISTS symbols (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fqname TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    file_path TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    body_sha256 TEXT NOT NULL,
    visibility TEXT,
    decorators_json TEXT,
    start_col INTEGER,
    end_col INTEGER,
    docstring TEXT
);

CREATE TABLE IF NOT EXISTS "references" (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    symbol_fqname TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line INTEGER NOT NULL,
    col INTEGER NOT NULL,
    ref_kind TEXT NOT NULL,
    ref_role TEXT
);

CREATE TABLE IF NOT EXISTS entrypoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    method TEXT,
    route_or_trigger TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line INTEGER NOT NULL,
    symbol_fqname TEXT,
    auth_symbols_json TEXT,
    col INTEGER,
    block_end_line INTEGER,
    confidence TEXT,
    rule_id TEXT,
    auth_status TEXT,
    auth_status_reason TEXT,
    auth_evidence TEXT
);

CREATE TABLE IF NOT EXISTS infra_artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line INTEGER NOT NULL,
    summary_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS unresolved_refs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path TEXT NOT NULL,
    line INTEGER NOT NULL,
    raw_symbol TEXT NOT NULL,
    language TEXT NOT NULL,
    ref_kind TEXT,
    ref_role TEXT,
    boundary_symbol TEXT
);

CREATE TABLE IF NOT EXISTS symbol_relations (
    source_fqname TEXT NOT NULL,
    target_fqname TEXT NOT NULL,
    kind TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line INTEGER NOT NULL,
    tier TEXT NOT NULL,
    UNIQUE(source_fqname, target_fqname, kind)
);

CREATE TABLE IF NOT EXISTS resources (
    id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    role TEXT NOT NULL,
    symbol_fqname TEXT,
    file_path TEXT NOT NULL,
    line INTEGER NOT NULL,
    rule_id TEXT
);

CREATE TABLE IF NOT EXISTS facts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line INTEGER NOT NULL,
    col INTEGER,
    end_line INTEGER,
    enclosing_fqname TEXT,
    name_text TEXT,
    name_fqname TEXT,
    receiver_text TEXT,
    args_json TEXT,
    extra_json TEXT
);

CREATE TABLE IF NOT EXISTS synthetic_symbols (
    fqname TEXT NOT NULL,
    kind TEXT NOT NULL,
    file_path TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    start_col INTEGER,
    end_line INTEGER NOT NULL,
    end_col INTEGER
);

CREATE TABLE IF NOT EXISTS units (
    unit_id TEXT PRIMARY KEY,
    language TEXT NOT NULL,
    tier TEXT NOT NULL,
    files_count INTEGER NOT NULL,
    fallback_reason TEXT,
    message TEXT,
    manifest_sha256 TEXT,
    files_sha256 TEXT,
    indexed_at_commit TEXT
);

CREATE TABLE IF NOT EXISTS dataflow_edges (
    id TEXT PRIMARY KEY,
    tool TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    entry_id TEXT NOT NULL,
    source_fqname TEXT NOT NULL,
    source_file TEXT NOT NULL,
    source_line INTEGER NOT NULL,
    sink_fqname TEXT,
    sink_file TEXT NOT NULL,
    sink_line INTEGER NOT NULL,
    sink_boundary_id TEXT NOT NULL,
    path_json TEXT NOT NULL,
    payload_hint TEXT,
    sarif_fingerprint TEXT
);

CREATE TABLE IF NOT EXISTS call_edges (
    caller_fqname TEXT NOT NULL,
    callee_fqname TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line INTEGER NOT NULL,
    edge_kind TEXT NOT NULL DEFAULT 'call'
);

CREATE TABLE IF NOT EXISTS symbol_roles (
    fqname TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    reason TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_files_unit_id ON files(unit_id);
CREATE INDEX IF NOT EXISTS idx_symbols_fqname ON symbols(fqname);
CREATE INDEX IF NOT EXISTS idx_symbols_name ON symbols(name);
CREATE INDEX IF NOT EXISTS idx_symbols_file_path ON symbols(file_path);
CREATE INDEX IF NOT EXISTS idx_refs_symbol_fqname ON "references"(symbol_fqname);
CREATE INDEX IF NOT EXISTS idx_refs_file_path ON "references"(file_path);
CREATE INDEX IF NOT EXISTS idx_entrypoints_file_path ON entrypoints(file_path);
CREATE INDEX IF NOT EXISTS idx_infra_artifacts_file_path ON infra_artifacts(file_path);
CREATE INDEX IF NOT EXISTS idx_unresolved_refs_file_path ON unresolved_refs(file_path);
CREATE INDEX IF NOT EXISTS idx_facts_file_path ON facts(file_path);
CREATE INDEX IF NOT EXISTS idx_facts_kind_name ON facts(kind, name_fqname);
CREATE INDEX IF NOT EXISTS idx_facts_register
    ON facts(file_path, line, args_json) WHERE kind = 'register';
CREATE INDEX IF NOT EXISTS idx_synthetic_symbols_file_path ON synthetic_symbols(file_path);
CREATE INDEX IF NOT EXISTS idx_symbol_relations_source ON symbol_relations(source_fqname);
CREATE INDEX IF NOT EXISTS idx_symbol_relations_target ON symbol_relations(target_fqname);
CREATE INDEX IF NOT EXISTS idx_symbol_relations_file_path ON symbol_relations(file_path);
CREATE INDEX IF NOT EXISTS idx_resources_id ON resources(id);
CREATE INDEX IF NOT EXISTS idx_resources_file_path ON resources(file_path);
CREATE INDEX IF NOT EXISTS idx_dataflow_edges_entry_id ON dataflow_edges(entry_id);
CREATE INDEX IF NOT EXISTS idx_dataflow_edges_source_file ON dataflow_edges(source_file);
CREATE INDEX IF NOT EXISTS idx_call_edges_caller ON call_edges(caller_fqname);
CREATE INDEX IF NOT EXISTS idx_call_edges_callee ON call_edges(callee_fqname);
CREATE INDEX IF NOT EXISTS idx_symbol_roles_role ON symbol_roles(role);

CREATE VIRTUAL TABLE IF NOT EXISTS code_search_fts USING fts5(
    file_path,
    symbol,
    text,
    kind UNINDEXED,
    fqname UNINDEXED,
    line UNINDEXED,
    tokenize='unicode61'
);
"""


def _parse_schema_major(version: str | None) -> int | None:
    if not version:
        return None
    major_part = version.strip().split(".", 1)[0]
    try:
        return int(major_part)
    except ValueError:
        return None


class IndexStore:
    """SQLite backing store for repository architecture index (index.db)."""

    def __init__(self, db_path: Path | str, *, read_only: bool = False) -> None:
        self.db_path = Path(db_path)
        self.read_only = read_only
        self._closed = False
        self._batch_depth = 0
        self._extra_tables: dict[str, TableSpec] = {}
        self.needs_full_rebuild = False
        if read_only:
            if str(self.db_path) == ":memory:":
                self.conn = sqlite3.connect(":memory:")
            else:
                uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
                self.conn = sqlite3.connect(uri, uri=True)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA temp_store=MEMORY")
            self.conn.execute("PRAGMA cache_size=-8192")
            self._check_schema_read_only()
            return
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        if str(self.db_path) != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA temp_store=MEMORY")
        self.conn.execute("PRAGMA cache_size=-16384")
        self.init_schema()

    def _check_schema_read_only(self) -> None:
        """Check schema version without executing DDL or write transactions."""
        existing = self._existing_tables()
        if not existing:
            return
        if "meta" not in existing:
            self.needs_full_rebuild = True
            return
        row = self.conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        major = _parse_schema_major(row[0] if row is not None else None)
        if major != SCHEMA_MAJOR:
            self.needs_full_rebuild = True

    @classmethod
    def from_repo(
        cls, repo_path: str | Path, cache_dir_override: str | Path | None = None
    ) -> IndexStore:
        """Create or open index.db at <cache>/repos/<repo-id>/index.db."""
        cache_paths = RepoCachePaths.from_repo(repo_path, cache_dir_override=cache_dir_override)
        cache_paths.ensure_dirs()
        return cls(cache_paths.index_db)

    def register_table(self, spec: TableSpec) -> None:
        """Register an additional index table for table-driven purge and upsert."""
        self._extra_tables[spec.name] = spec

    def _registered_tables(self) -> dict[str, TableSpec]:
        if not self._extra_tables:
            return dict(TABLE_REGISTRY)
        return {**TABLE_REGISTRY, **self._extra_tables}

    def _existing_tables(self) -> set[str]:
        rows = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        return {row[0] for row in rows if not row[0].startswith("code_search_fts_")}

    def init_schema(self) -> None:
        """Initialize table schema and indexes, flagging lower-MAJOR DBs for rebuild."""
        existing = self._existing_tables()
        if existing:
            if "meta" not in existing:
                self.needs_full_rebuild = True
                return
            row = self.conn.execute(
                "SELECT value FROM meta WHERE key = 'schema_version'"
            ).fetchone()
            major = _parse_schema_major(row[0] if row is not None else None)
            if major != SCHEMA_MAJOR:
                self.needs_full_rebuild = True
                return

        self.needs_full_rebuild = False
        with self.conn:
            self.conn.executescript(SCHEMA_SQL)
            self._ensure_v2_columns()
            if self.conn.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_MAJOR:
                self.conn.execute(f"PRAGMA user_version = {SCHEMA_MAJOR}")
            self.conn.executemany(
                "INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)",
                [
                    ("schema_version", SCHEMA_VERSION),
                    ("arch_indexer_version", __version__),
                    ("created_at_commit", ""),
                ],
            )

    def _ensure_v2_columns(self) -> None:
        """Add additive MINOR v2 columns when opening an older v2 index.db."""
        additions = {
            "files": [("ecosystem", "TEXT"), ("api_hash", "TEXT")],
            "references": [("ref_role", "TEXT")],
            "entrypoints": [
                ("auth_status", "TEXT"),
                ("auth_status_reason", "TEXT"),
                ("auth_evidence", "TEXT"),
            ],
            "unresolved_refs": [
                ("ref_kind", "TEXT"),
                ("ref_role", "TEXT"),
                ("boundary_symbol", "TEXT"),
            ],
        }
        for table, cols in additions.items():
            present = {
                row[1] for row in self.conn.execute(f'PRAGMA table_info("{table}")').fetchall()
            }
            for col_name, col_type in cols:
                if col_name not in present:
                    self.conn.execute(f'ALTER TABLE "{table}" ADD COLUMN "{col_name}" {col_type}')

    def get_meta(self, key: str) -> str | None:
        """Read a metadata value from the ``meta`` table."""
        if "meta" not in self._existing_tables():
            return None
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row is not None else None

    def set_meta(self, key: str, value: str) -> None:
        """Write a metadata value in the ``meta`` table."""
        with self._tx():
            self.conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                (key, value),
            )

    @contextmanager
    def batch(self) -> Iterator[None]:
        """Coalesce nested store writes into a single SQLite transaction."""
        if self._batch_depth == 0:
            with self.conn:
                self._batch_depth += 1
                try:
                    yield
                finally:
                    self._batch_depth -= 1
        else:
            self._batch_depth += 1
            try:
                yield
            finally:
                self._batch_depth -= 1

    @contextmanager
    def _tx(self) -> Iterator[None]:
        if self._batch_depth > 0:
            yield
        else:
            with self.conn:
                yield

    def query_dicts(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        """Execute a SELECT and return rows as dicts without sqlite3.Row overhead."""
        cursor = self.conn.cursor()
        cursor.row_factory = None
        cursor.execute(sql, params)
        cols = [desc[0] for desc in cursor.description]
        return [dict(zip(cols, row, strict=False)) for row in cursor.fetchall()]

    def clear_all(self) -> None:
        """Drop all tables and recreate schema v2 for a clean full index."""
        existing = self._existing_tables()
        with self.conn:
            for table in sorted(existing):
                self.conn.execute(f'DROP TABLE IF EXISTS "{table}"')
        self.init_schema()

    def close(self) -> None:
        """Close database connection."""
        if self._closed:
            return
        self._closed = True
        if not self.read_only and str(self.db_path) != ":memory:":
            with suppress(sqlite3.Error):
                self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self.conn.execute("PRAGMA journal_mode=DELETE")
        self.conn.close()

    def __enter__(self) -> IndexStore:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def upsert_rows(self, table_name: str, rows: Iterable[dict[str, Any]]) -> None:
        """Insert or replace rows in deterministic order for any registered table."""
        with self._tx():
            self._upsert_rows(table_name, rows)

    def _upsert_rows(self, table_name: str, rows: Iterable[dict[str, Any]]) -> None:
        spec = self._registered_tables().get(table_name)
        if spec is None:
            raise KeyError(f"Unknown index table: {table_name!r}")
        if not spec.columns:
            raise ValueError(f"Table {table_name!r} has no registered columns for upsert")

        row_list = list(rows)
        if not row_list:
            return
        if spec.sort_key is not None:
            row_list = sorted(row_list, key=spec.sort_key)

        records = [
            tuple(
                row[col] if col in spec.required_columns else row.get(col) for col in spec.columns
            )
            for row in row_list
        ]
        verb = "INSERT OR REPLACE" if spec.upsert_mode == "replace" else "INSERT"
        col_sql = ", ".join(f'"{col}"' for col in spec.columns)
        placeholders = ", ".join("?" for _ in spec.columns)
        self.conn.executemany(
            f'{verb} INTO "{spec.name}" ({col_sql}) VALUES ({placeholders})',
            records,
        )

    def insert_files(self, files: Iterable[dict[str, Any]]) -> None:
        """Insert file records in deterministic row order by path."""
        self.upsert_rows("files", files)

    def _insert_files(self, files: Iterable[dict[str, Any]]) -> None:
        self._upsert_rows("files", files)

    def insert_symbols(self, symbols: Iterable[dict[str, Any]]) -> None:
        """Insert symbol records in deterministic row order."""
        self.upsert_rows("symbols", symbols)

    def _insert_symbols(self, symbols: Iterable[dict[str, Any]]) -> None:
        self._upsert_rows("symbols", symbols)

    def insert_code_search_rows(self, rows: Iterable[tuple[str, str, str, str, str, int]]) -> None:
        """Insert pre-built FTS5 code-search rows in deterministic order."""
        with self._tx():
            self._insert_code_search_rows(rows)

    def _insert_code_search_rows(self, rows: Iterable[tuple[str, str, str, str, str, int]]) -> None:
        row_list = list(rows)
        if not row_list:
            return
        self.conn.executemany(
            "INSERT INTO code_search_fts (file_path, symbol, text, kind, fqname, line) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            row_list,
        )

    def insert_references(self, refs: Iterable[dict[str, Any]]) -> None:
        """Insert reference records in deterministic row order into quoted "references" table."""
        self.upsert_rows("references", refs)

    def _insert_references(self, refs: Iterable[dict[str, Any]]) -> None:
        self._upsert_rows("references", refs)

    def insert_entrypoints(self, entrypoints: Iterable[dict[str, Any]]) -> None:
        """Insert entrypoints in deterministic row order."""
        self.upsert_rows("entrypoints", entrypoints)

    def _insert_entrypoints(self, entrypoints: Iterable[dict[str, Any]]) -> None:
        self._upsert_rows("entrypoints", entrypoints)

    def insert_infra_artifacts(self, infra: Iterable[dict[str, Any]]) -> None:
        """Insert infra artifacts in deterministic row order."""
        self.upsert_rows("infra_artifacts", infra)

    def _insert_infra_artifacts(self, infra: Iterable[dict[str, Any]]) -> None:
        self._upsert_rows("infra_artifacts", infra)

    def insert_unresolved_refs(self, unresolved: Iterable[dict[str, Any]]) -> None:
        """Insert unresolved refs in deterministic row order."""
        self.upsert_rows("unresolved_refs", unresolved)

    def _insert_unresolved_refs(self, unresolved: Iterable[dict[str, Any]]) -> None:
        self._upsert_rows("unresolved_refs", unresolved)

    def insert_facts(self, facts: Iterable[dict[str, Any]]) -> None:
        """Insert extracted facts in deterministic row order."""
        self.upsert_rows("facts", facts)

    def insert_symbol_relations(self, relations: Iterable[dict[str, Any]]) -> None:
        """Insert symbol inheritance/implementation/override relations in deterministic order."""
        self.upsert_rows("symbol_relations", relations)

    def get_symbol_relation_records(self) -> list[dict[str, Any]]:
        """Return every symbol relation row in deterministic order."""
        return self.query_dicts(
            """
            SELECT source_fqname, target_fqname, kind, file_path, line, tier
            FROM symbol_relations
            ORDER BY source_fqname, kind, target_fqname, file_path, line
            """
        )

    def insert_resources(self, resources: Iterable[dict[str, Any]]) -> None:
        """Insert shared resource records in deterministic row order."""
        self.upsert_rows("resources", resources)

    def get_resource_records(self) -> list[dict[str, Any]]:
        """Return every shared resource record in deterministic order."""
        return self.query_dicts(
            """
            SELECT id, kind, value, role, symbol_fqname, file_path, line, rule_id
            FROM resources
            ORDER BY id, role, file_path, line, symbol_fqname
            """
        )

    def replace_resources(self, resources: Iterable[dict[str, Any]]) -> None:
        """Replace the whole resources table, leaving it untouched when nothing changed."""
        rows = sorted(
            (
                {
                    "id": row["id"],
                    "kind": row["kind"],
                    "value": row["value"],
                    "role": row["role"],
                    "symbol_fqname": row.get("symbol_fqname"),
                    "file_path": row["file_path"],
                    "line": row["line"],
                    "rule_id": row.get("rule_id"),
                }
                for row in resources
            ),
            key=TABLE_REGISTRY["resources"].sort_key,
        )
        if rows == self.get_resource_records():
            return
        with self._tx():
            self.conn.execute("DELETE FROM resources")
            self._upsert_rows("resources", rows)

    def insert_synthetic_symbols(self, symbols: Iterable[dict[str, Any]]) -> None:
        """Insert synthetic ``<module>``/block symbols in deterministic row order."""
        self.upsert_rows("synthetic_symbols", symbols)

    def get_synthetic_symbol_records(self) -> list[dict[str, Any]]:
        """Return every synthetic symbol row in deterministic order."""
        return self.query_dicts(
            """
            SELECT fqname, kind, file_path, start_line, start_col, end_line, end_col
            FROM synthetic_symbols
            ORDER BY file_path, start_line, start_col, fqname
            """
        )

    def replace_synthetic_symbols(self, symbols: Iterable[dict[str, Any]]) -> None:
        """Replace the whole synthetic table, leaving it untouched when nothing changed."""
        rows = sorted(
            (
                {
                    "fqname": row["fqname"],
                    "kind": row["kind"],
                    "file_path": row["file_path"],
                    "start_line": row["start_line"],
                    "start_col": row.get("start_col"),
                    "end_line": row["end_line"],
                    "end_col": row.get("end_col"),
                }
                for row in symbols
            ),
            key=TABLE_REGISTRY["synthetic_symbols"].sort_key,
        )
        if rows == self.get_synthetic_symbol_records():
            return
        with self._tx():
            self.conn.execute("DELETE FROM synthetic_symbols")
            self._upsert_rows("synthetic_symbols", rows)

    def get_call_edge_records(self) -> list[dict[str, Any]]:
        """Return every persisted call edge in deterministic order."""
        return self.query_dicts(
            """
            SELECT caller_fqname, callee_fqname, file_path, line, edge_kind
            FROM call_edges
            ORDER BY file_path, line, caller_fqname, callee_fqname, edge_kind
            """
        )

    def replace_call_edges(self, edges: Iterable[dict[str, Any]]) -> None:
        """Replace the whole call_edges table deterministically in one transaction."""
        rows = sorted(
            (
                {
                    "caller_fqname": row["caller_fqname"],
                    "callee_fqname": row["callee_fqname"],
                    "file_path": row["file_path"],
                    "line": int(row["line"]),
                    "edge_kind": row.get("edge_kind", "call") or "call",
                }
                for row in edges
            ),
            key=TABLE_REGISTRY["call_edges"].sort_key,
        )
        with self._tx():
            self.conn.execute("DELETE FROM call_edges")
            if rows:
                self._upsert_rows("call_edges", rows)

    def get_symbol_role_records(self) -> list[dict[str, Any]]:
        """Return every persisted symbol role in deterministic fqname order."""
        return self.query_dicts(
            """
            SELECT fqname, role, reason
            FROM symbol_roles
            ORDER BY fqname
            """
        )

    def replace_symbol_roles(self, roles: Iterable[dict[str, Any]]) -> None:
        """Replace the whole symbol_roles table deterministically in one transaction."""
        rows = sorted(
            (
                {
                    "fqname": row["fqname"],
                    "role": row["role"],
                    "reason": row["reason"],
                }
                for row in roles
            ),
            key=TABLE_REGISTRY["symbol_roles"].sort_key,
        )
        with self._tx():
            self.conn.execute("DELETE FROM symbol_roles")
            if rows:
                self._upsert_rows("symbol_roles", rows)

    def get_dataflow_edges(self, *, entry_ids: Iterable[str] | None = None) -> list[dict[str, Any]]:
        """Return persisted dataflow edges in deterministic order."""
        entry_filter = (
            sorted({str(eid) for eid in entry_ids if eid}) if entry_ids is not None else None
        )
        if entry_filter:
            placeholders = ", ".join("?" for _ in entry_filter)
            return self.query_dicts(
                f"""
                SELECT id, tool, tool_version, rule_id, entry_id, source_fqname, source_file,
                       source_line, sink_fqname, sink_file, sink_line, sink_boundary_id,
                       path_json, payload_hint, sarif_fingerprint
                FROM dataflow_edges
                WHERE entry_id IN ({placeholders})
                ORDER BY entry_id, source_file, source_line, sink_file, sink_line,
                         sink_boundary_id, id
                """,
                tuple(entry_filter),
            )
        return self.query_dicts(
            """
            SELECT id, tool, tool_version, rule_id, entry_id, source_fqname, source_file,
                   source_line, sink_fqname, sink_file, sink_line, sink_boundary_id,
                   path_json, payload_hint, sarif_fingerprint
            FROM dataflow_edges
            ORDER BY entry_id, source_file, source_line, sink_file, sink_line,
                     sink_boundary_id, id
            """
        )

    def replace_dataflow_edges(
        self,
        rows: Iterable[dict[str, Any]],
        *,
        entry_ids: Iterable[str] | None = None,
    ) -> None:
        """Replace dataflow_edges rows deterministically in one transaction.

        ``entry_ids`` limits the delete to those entry points; ``None`` replaces every row.
        """
        spec = TABLE_REGISTRY["dataflow_edges"]
        row_list = sorted(
            (
                {
                    "id": row["id"],
                    "tool": row["tool"],
                    "tool_version": row["tool_version"],
                    "rule_id": row["rule_id"],
                    "entry_id": row["entry_id"],
                    "source_fqname": row["source_fqname"],
                    "source_file": row["source_file"],
                    "source_line": int(row["source_line"]),
                    "sink_fqname": row.get("sink_fqname"),
                    "sink_file": row["sink_file"],
                    "sink_line": int(row["sink_line"]),
                    "sink_boundary_id": row["sink_boundary_id"],
                    "path_json": row["path_json"],
                    "payload_hint": row.get("payload_hint"),
                    "sarif_fingerprint": row.get("sarif_fingerprint"),
                }
                for row in rows
            ),
            key=spec.sort_key,
        )
        with self._tx():
            if entry_ids is None:
                self.conn.execute("DELETE FROM dataflow_edges")
            else:
                replaced = sorted({str(eid) for eid in entry_ids if eid})
                if replaced:
                    placeholders = ", ".join("?" for _ in replaced)
                    self.conn.execute(
                        f"DELETE FROM dataflow_edges WHERE entry_id IN ({placeholders})",
                        tuple(replaced),
                    )
            if row_list:
                self._upsert_rows("dataflow_edges", row_list)

    def insert_unit_data(
        self,
        *,
        unit_id: str | None = None,
        files: Iterable[dict[str, Any]] = (),
        symbols: Iterable[dict[str, Any]] = (),
        references: Iterable[dict[str, Any]] = (),
        entrypoints: Iterable[dict[str, Any]] = (),
        infra_artifacts: Iterable[dict[str, Any]] = (),
        unresolved_refs: Iterable[dict[str, Any]] = (),
        **extra_tables: Iterable[dict[str, Any]],
    ) -> None:
        """Stream insertion of all artifacts extracted from a unit within a single transaction."""
        batches: dict[str, Iterable[dict[str, Any]]] = {
            "files": files,
            "symbols": symbols,
            "references": references,
            "entrypoints": entrypoints,
            "infra_artifacts": infra_artifacts,
            "unresolved_refs": unresolved_refs,
            **extra_tables,
        }
        if unit_id is not None:
            batches["files"] = [
                {**f, "unit_id": f.get("unit_id") or unit_id} for f in batches["files"]
            ]
        with self._tx():
            for table_name in self._registered_tables():
                rows = batches.get(table_name)
                if rows:
                    self._upsert_rows(table_name, rows)

    def insert_unit_record(
        self,
        *,
        unit_id: str,
        language: str,
        tier: str,
        files_count: int,
        fallback_reason: str | None = None,
        message: str = "",
        manifest_sha256: str | None = None,
        files_sha256: str | None = None,
        indexed_at_commit: str | None = None,
    ) -> None:
        """Record how one indexing unit resolved (tier, hashes, fallback reason, message)."""
        self.upsert_rows(
            "units",
            [
                {
                    "unit_id": unit_id,
                    "language": language,
                    "tier": tier,
                    "files_count": files_count,
                    "fallback_reason": fallback_reason,
                    "message": message,
                    "manifest_sha256": manifest_sha256,
                    "files_sha256": files_sha256,
                    "indexed_at_commit": indexed_at_commit,
                }
            ],
        )

    def get_unit_records(self) -> list[dict[str, Any]]:
        """Return every unit's tier and fallback detail in deterministic unit-id order."""
        return self.query_dicts(
            """
            SELECT unit_id, language, tier, files_count, fallback_reason, message
            FROM units
            ORDER BY unit_id
            """
        )

    def get_unit_states(self) -> list[dict[str, Any]]:
        """Return every unit's full incremental state record in deterministic unit-id order."""
        return self.query_dicts(
            """
            SELECT unit_id, language, tier, files_count, fallback_reason, message,
                   manifest_sha256, files_sha256, indexed_at_commit
            FROM units
            ORDER BY unit_id
            """
        )

    def get_file_records(self, *, include_unit_id: bool = False) -> list[dict[str, Any]]:
        """Return every indexed file record in deterministic path order."""
        present = {row[1] for row in self.conn.execute('PRAGMA table_info("files")').fetchall()}
        api_hash_sql = "api_hash" if "api_hash" in present else "NULL AS api_hash"
        cols = f"path, language, sha256, line_count, module, tier, fallback_reason, {api_hash_sql}"
        if include_unit_id:
            cols += ", unit_id"
        return self.query_dicts(f"SELECT {cols} FROM files ORDER BY path")

    def get_entrypoint_records(self) -> list[dict[str, Any]]:
        """Return every entrypoint in deterministic file/line order."""
        present = {
            row[1] for row in self.conn.execute('PRAGMA table_info("entrypoints")').fetchall()
        }
        status_sql = "auth_status" if "auth_status" in present else "NULL AS auth_status"
        reason_sql = (
            "auth_status_reason"
            if "auth_status_reason" in present
            else "NULL AS auth_status_reason"
        )
        evidence_sql = "auth_evidence" if "auth_evidence" in present else "NULL AS auth_evidence"
        return self.query_dicts(
            f"""
            SELECT kind, name, method, route_or_trigger, file_path, line, symbol_fqname,
                   auth_symbols_json, col, block_end_line, confidence, rule_id,
                   {status_sql}, {reason_sql}, {evidence_sql}
            FROM entrypoints
            ORDER BY file_path, line, kind, name
            """
        )

    def get_symbol_records(self) -> list[dict[str, Any]]:
        """Return every indexed symbol record in deterministic order."""
        return self.query_dicts(
            """
            SELECT fqname, name, kind, file_path, start_line, end_line, body_sha256,
                   visibility, decorators_json
            FROM symbols
            ORDER BY file_path, start_line, end_line, fqname, kind
            """
        )

    def _file_keyed_tables(self) -> list[TableSpec]:
        specs = [spec for spec in self._registered_tables().values() if spec.file_column]
        specs.sort(key=lambda s: 1 if s.name == "files" else 0)
        return specs

    def _unit_keyed_tables(self) -> list[TableSpec]:
        return [spec for spec in self._registered_tables().values() if spec.unit_column]

    def _purge_files_in_tx(self, purged: list[str], *, exclude_tables: Iterable[str] = ()) -> None:
        if not purged:
            return
        excluded = set(exclude_tables)
        params = [(path,) for path in purged]
        for spec in self._file_keyed_tables():
            if spec.name in excluded:
                continue
            self.conn.executemany(
                f'DELETE FROM "{spec.name}" WHERE "{spec.file_column}" = ?',
                params,
            )
        if "code_search_fts" not in excluded and "code_search_fts" in self._existing_tables():
            self.conn.execute(
                'DELETE FROM "code_search_fts" WHERE "file_path" IN (SELECT value FROM json_each(?))',
                (json.dumps(purged),),
            )
        stashed = _load_superseded_entrypoints(self.conn)
        if stashed:
            gone = set(purged)
            _save_superseded_entrypoints(
                self.conn, [row for row in stashed if row.get("file_path") not in gone]
            )

    def purge_files(self, paths: Iterable[str], *, exclude_tables: Iterable[str] = ()) -> list[str]:
        """Delete every row referencing the given file paths from all registered tables.

        Returns the sorted list of purged paths. Safe to call with an empty list and
        idempotent, so a deleted file can never remain indexed in any table.
        """
        purged = sorted({str(path) for path in paths if path})
        if not purged:
            return []
        with self._tx():
            self._purge_files_in_tx(purged, exclude_tables=exclude_tables)
        return purged

    def purge_infra_artifacts(self, paths: Iterable[str]) -> list[str]:
        """Delete only ``infra_artifacts`` rows for the given file paths."""
        purged = sorted({str(path) for path in paths if path})
        if not purged:
            return []
        with self._tx():
            self.conn.executemany(
                'DELETE FROM "infra_artifacts" WHERE "file_path" = ?',
                [(path,) for path in purged],
            )
        return purged

    def purge_unit(
        self,
        unit_id: str,
        *,
        remove_unit: bool = True,
        exclude_tables: Iterable[str] = (),
    ) -> list[str]:
        """Delete all rows in every registered table for files belonging to ``unit_id``.

        Also deletes rows keyed directly by ``unit_id`` (including ``units`` when
        ``remove_unit`` is true). Returns the sorted list of file paths purged.
        """
        rows = self.conn.execute(
            "SELECT path FROM files WHERE unit_id = ? ORDER BY path",
            (unit_id,),
        ).fetchall()
        purged = [row[0] for row in rows]
        with self._tx():
            self._purge_files_in_tx(purged, exclude_tables=exclude_tables)
            for spec in self._unit_keyed_tables():
                if spec.name == "units" and not remove_unit:
                    continue
                self.conn.execute(
                    f'DELETE FROM "{spec.name}" WHERE "{spec.unit_column}" = ?',
                    (unit_id,),
                )
        return purged

    def purge_rule_entrypoints(self) -> int:
        """Delete previously evaluated rule-derived entrypoints (excluding SCIP-enriched rows).

        Also re-inserts plugin entrypoints stashed in ``meta`` by
        :func:`stash_superseded_entrypoints` and clears the stash, so route sources
        re-evaluate against the same rows a full index would see. Returns the number of
        rule-derived rows deleted.
        """
        cols = ", ".join(TABLE_REGISTRY["entrypoints"].columns)
        with self._tx():
            cursor = self.conn.execute(
                "DELETE FROM entrypoints WHERE rule_id IS NOT NULL AND rule_id NOT LIKE 'scip:%'"
            )
            stashed = _load_superseded_entrypoints(self.conn)
            if stashed:
                placeholders = ", ".join("?" for _ in TABLE_REGISTRY["entrypoints"].columns)
                self.conn.executemany(
                    f"INSERT INTO entrypoints ({cols}) VALUES ({placeholders})",
                    [
                        tuple(row.get(c) for c in TABLE_REGISTRY["entrypoints"].columns)
                        for row in stashed
                    ],
                )
            self.conn.execute("DELETE FROM meta WHERE key = ?", (SUPERSEDED_ENTRYPOINTS_META_KEY,))
        return int(cursor.rowcount or 0)

    def get_summary(
        self,
        *,
        include_tests: bool | None = None,
        scope_options: ScopeOptions | None = None,
    ) -> dict[str, Any]:
        """Collect index summary metrics.

        ``include_tests=None`` reports the raw index tables. When a boolean is passed, the
        counts are scoped exactly like ``master-index.json``/``graph.json``: test files
        (and their symbols, references, entrypoints, infra artifacts and unresolved refs)
        are excluded unless ``include_tests`` is true. The index command uses that scoped
        form so its printed summary cannot disagree with the artifacts.
        """
        scoped = include_tests is not None
        include_test_rows = bool(include_tests)

        def keep(path: str) -> bool:
            return not scoped or in_scope(path, include_test_rows, scope_options=scope_options)

        cursor = self.conn.cursor()

        cursor.execute(
            """
            SELECT path, language, tier
            FROM files
            ORDER BY path
            """
        )
        all_file_rows = cursor.fetchall()
        file_rows = [row for row in all_file_rows if keep(row["path"])]
        breakdown_counts: dict[tuple[str, str], int] = {}
        for row in file_rows:
            key = (row["language"], row["tier"])
            breakdown_counts[key] = breakdown_counts.get(key, 0) + 1
        files_breakdown = [
            (language, tier, count) for (language, tier), count in sorted(breakdown_counts.items())
        ]
        total_files = len(file_rows)

        def scoped_count(table: str, column: str = "file_path") -> int:
            cursor.execute(f'SELECT {column}, COUNT(*) FROM "{table}" GROUP BY {column}')
            return sum(count for path, count in cursor.fetchall() if keep(path))

        total_symbols = scoped_count("symbols")
        total_references = scoped_count("references")
        total_entrypoints = scoped_count("entrypoints")
        total_infra = scoped_count("infra_artifacts")

        # Split unresolved references into external-library symbols (expected) and
        # repository-owned symbols (a real index defect). Totals stay unchanged. The
        # namespace sets stay unscoped so the split matches master-index.json.
        cursor.execute("SELECT DISTINCT module FROM files")
        repo_modules = [row[0] for row in cursor.fetchall() if row[0]]
        cursor.execute("SELECT fqname FROM symbols")
        repo_fqnames = [row[0] for row in cursor.fetchall() if row[0]]
        cursor.execute("SELECT file_path, raw_symbol FROM unresolved_refs")
        unresolved_symbols = [raw for path, raw in cursor.fetchall() if keep(path)]
        total_unresolved = len(unresolved_symbols)
        unresolved_external, unresolved_in_repo = split_unresolved_refs(
            iter(unresolved_symbols), repo_modules, repo_fqnames
        )

        return {
            "total_files": total_files,
            "excluded_test_files": (len(all_file_rows) - total_files) if scoped else 0,
            "files_breakdown": files_breakdown,
            "total_symbols": total_symbols,
            "total_references": total_references,
            "total_entrypoints": total_entrypoints,
            "total_infra_artifacts": total_infra,
            "total_unresolved_refs": total_unresolved,
            "unresolved_external_refs": unresolved_external,
            "unresolved_in_repo_refs": unresolved_in_repo,
            "units": self.get_unit_records(),
        }

    def format_summary(
        self,
        *,
        include_tests: bool | None = None,
        scope_options: ScopeOptions | None = None,
    ) -> str:
        """Format the index summary line plus each unit's tier and fallback detail."""
        summary = self.get_summary(include_tests=include_tests, scope_options=scope_options)
        breakdown_parts = [
            f"{lang}: {count} [{tier}]" for lang, tier, count in summary["files_breakdown"]
        ]
        breakdown_str = f" ({', '.join(breakdown_parts)})" if breakdown_parts else ""
        excluded = summary["excluded_test_files"]
        excluded_str = f" [{excluded} test file(s) excluded]" if excluded else ""
        lines = [
            f"Indexed {summary['total_files']} files{breakdown_str}: "
            f"{summary['total_symbols']} symbols, "
            f"{summary['total_references']} references, "
            f"{summary['total_entrypoints']} entrypoints, "
            f"{summary['total_infra_artifacts']} infra artifacts, "
            f"{summary['total_unresolved_refs']} unresolved refs "
            f"({summary['unresolved_external_refs']} external, "
            f"{summary['unresolved_in_repo_refs']} in-repo){excluded_str}"
        ]
        if summary["units"]:
            lines.append("Unit tiers:")
            lines.extend(self._format_unit_row(unit) for unit in summary["units"])
        return "\n".join(lines)

    @staticmethod
    def _format_unit_row(unit: dict[str, Any]) -> str:
        detail = f"  {unit['unit_id']}: {unit['files_count']} files [{unit['tier']}"
        if unit["fallback_reason"]:
            detail += f": {unit['fallback_reason']}"
        detail += "]"
        if unit["message"]:
            detail += f" — {unit['message']}"
        return detail
