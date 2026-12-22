"""Synthetic ``<module>`` and block symbols (spec §4.5 ``synthetic_symbols``, §6.1).

Top-level and ``if __name__ == "__main__":`` code belongs to no function, so its calls had
no caller and were dropped from the graph. These symbols give that code an owner without
touching the ``symbols`` table, which ``query``, ``planner`` and the delta snapshot read.
Only ``graph.py`` loads them.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from typing import Any

# Languages with executable top-level code; Java has none, so it gets no <module> symbol.
MODULE_SYMBOL_LANGUAGES = frozenset({"python", "typescript"})
MODULE_SUFFIX = "<module>"


def shared_module_names(files: Iterable[dict[str, Any]]) -> frozenset[str]:
    """Module names used by more than one file across the whole index."""
    counts = Counter(f["module"] for f in files if f.get("language") in MODULE_SYMBOL_LANGUAGES)
    return frozenset(module for module, count in counts.items() if count > 1)


def module_symbol_fqname(module: str, path: str, *, shared: bool = False) -> str:
    """``<file module>.<module>``; ``@<path>`` is appended when several files share a module."""
    base = f"{module}.{MODULE_SUFFIX}" if module else MODULE_SUFFIX
    return f"{base}@{path}" if shared else base


def build_synthetic_symbols(
    files: list[dict[str, Any]],
    entrypoints: list[dict[str, Any]],
    *,
    shared_modules: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    """One ``module`` symbol per file plus a ``block`` symbol per guarded entry block.

    A block takes the entry's existing ``symbol_fqname`` (``<module>.__main__``) so the
    entry resolves to it; an entry without one gets ``<module symbol>#L<line>``.
    """
    eligible = [f for f in files if f.get("language") in MODULE_SYMBOL_LANGUAGES]
    if shared_modules is None:
        shared_modules = shared_module_names(eligible)
    module_fq_by_path: dict[str, str] = {}
    shared_paths: set[str] = set()
    symbols: list[dict[str, Any]] = []
    for record in sorted(eligible, key=lambda f: f["path"]):
        shared = record["module"] in shared_modules
        if shared:
            shared_paths.add(record["path"])
        fqname = module_symbol_fqname(record["module"], record["path"], shared=shared)
        module_fq_by_path[record["path"]] = fqname
        symbols.append(
            {
                "fqname": fqname,
                "name": MODULE_SUFFIX,
                "kind": "module",
                "file_path": record["path"],
                "start_line": 1,
                "start_col": 0,
                "end_line": max(int(record.get("line_count") or 0), 1),
                "end_col": None,
            }
        )

    seen: set[tuple[str, str]] = set()
    for entry in sorted(entrypoints, key=lambda e: (e["file_path"], e["line"], e["name"])):
        end_line = entry.get("block_end_line")
        path = entry["file_path"]
        if not end_line:
            continue
        fqname = entry.get("symbol_fqname")
        if path not in module_fq_by_path and (not fqname or "#L" not in fqname):
            continue
        if fqname and path in shared_paths and not fqname.endswith(f"@{path}"):
            fqname = f"{fqname}@{path}"
        elif not fqname:
            fqname = f"{module_fq_by_path[path]}#L{entry['line']}"
        if (path, fqname) in seen:
            continue
        seen.add((path, fqname))
        name = (
            fqname.rsplit("@", 1)[0].rsplit(".", 1)[-1]
            if "#L" not in fqname
            else f"block@L{entry['line']}"
        )
        symbols.append(
            {
                "fqname": fqname,
                "name": name,
                "kind": "block",
                "file_path": path,
                "start_line": entry["line"],
                "start_col": entry.get("col") or 0,
                "end_line": max(int(end_line), entry["line"]),
                "end_col": None,
            }
        )
    return symbols


def module_boot_edges(
    entrypoints: Iterable[dict[str, Any]],
    synth_rows: Iterable[dict[str, Any]],
    active_callers: set[str] | frozenset[str],
) -> list[dict[str, Any]]:
    """Emit ``__main__ -> <module>`` ``boots`` edges for Python files with top-level calls."""
    module_fq_by_file = {
        row["file_path"]: row["fqname"]
        for row in synth_rows
        if row.get("kind") == "module" and row.get("file_path") and row.get("fqname")
    }
    edges: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, int]] = set()
    for ep in entrypoints:
        if ep.get("kind") != "main":
            continue
        caller_fq = ep.get("symbol_fqname")
        file_path = ep.get("file_path") or ""
        if not caller_fq or not file_path.endswith(".py"):
            continue
        mod_fq = module_fq_by_file.get(file_path)
        if not mod_fq or mod_fq == caller_fq or mod_fq not in active_callers:
            continue
        line = int(ep.get("line") or 0)
        key = (caller_fq, mod_fq, file_path, line)
        if key in seen:
            continue
        seen.add(key)
        edges.append(
            {
                "caller_fqname": caller_fq,
                "callee_fqname": mod_fq,
                "file_path": file_path,
                "line": line,
                "edge_kind": "boots",
            }
        )
    return edges
