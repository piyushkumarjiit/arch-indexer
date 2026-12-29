"""Differential conformance check comparing fast-reader call edges against SCIP."""

from __future__ import annotations

import argparse
import json
import sqlite3
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tree_sitter import Node

from arch_indexer.facts.columns import LineColumns
from arch_indexer.storage.state import _parser_for_suffix

_REEXPORT_FILES = frozenset({"__init__.py", "index.ts", "index.tsx", "index.js", "mod.rs"})
_CONSTRUCTOR_KINDS = frozenset({"class", "struct", "interface", "record"})
_CONSTRUCTOR_NAMES = frozenset({"<constructor>", "__init__"})
_COVERAGE_FLOOR = 0.50


@dataclass(frozen=True)
class _TargetSymbol:
    file_path: str
    start_line: int
    end_line: int
    name: str
    kind: str

    @property
    def span_size(self) -> int:
        return self.end_line - self.start_line


@dataclass(frozen=True)
class _ResolvedEdge:
    call_file: str
    call_line: int
    targets: tuple[_TargetSymbol, ...]
    caller_fqname: str
    callee_fqname: str

    @property
    def target_names(self) -> frozenset[str]:
        return frozenset(t.name.lower() for t in self.targets)


def _open_readonly(db_path: Path) -> sqlite3.Connection:
    resolved = db_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Index database not found: {db_path}")
    return sqlite3.connect(f"file:{resolved}?mode=ro", uri=True)


def _load_index(db_path: Path) -> dict[str, Any]:
    conn = _open_readonly(db_path)
    try:
        files = {
            r[0]: {"path": r[0], "language": r[1], "sha256": r[2], "tier": r[3]}
            for r in conn.execute("SELECT path, language, sha256, tier FROM files")
        }
        symbols: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in conn.execute(
            "SELECT fqname, name, kind, file_path, start_line, end_line FROM symbols"
        ):
            start_line = int(r[4])
            end_line = max(start_line, int(r[5]))
            symbols[r[0]].append(
                {
                    "fqname": r[0],
                    "name": r[1],
                    "kind": r[2],
                    "file_path": r[3],
                    "start_line": start_line,
                    "end_line": end_line,
                }
            )
        edges = [
            {
                "caller_fqname": r[0],
                "callee_fqname": r[1],
                "file_path": r[2],
                "line": int(r[3]),
                "edge_kind": r[4],
            }
            for r in conn.execute(
                "SELECT caller_fqname, callee_fqname, file_path, line, edge_kind "
                "FROM call_edges ORDER BY file_path, line, caller_fqname, callee_fqname, edge_kind"
            )
        ]
        unresolved = {
            (r[0], int(r[1])) for r in conn.execute("SELECT file_path, line FROM unresolved_refs")
        }
        call_ref_cols: dict[tuple[str, str, int], list[int]] = defaultdict(list)
        for r in conn.execute(
            "SELECT symbol_fqname, file_path, line, col FROM \"references\" WHERE ref_kind = 'call'"
        ):
            call_ref_cols[(r[0], r[1], int(r[2]))].append(int(r[3]))
    finally:
        conn.close()
    return {
        "files": files,
        "symbols": symbols,
        "edges": edges,
        "unresolved": unresolved,
        "call_ref_cols": call_ref_cols,
    }


def _short_name(fqname: str) -> str:
    tail = fqname.rsplit(".", 1)[-1].rsplit(":", 1)[-1].rsplit("/", 1)[-1]
    return tail.rstrip("().#")


def _is_reexport(path: str) -> bool:
    return Path(path).name in _REEXPORT_FILES


_TERMINAL_NAME_TYPES = frozenset(
    {
        "identifier",
        "property_identifier",
        "private_property_identifier",
        "field_identifier",
        "type_identifier",
        "jsx_identifier",
        "super",
        "this",
    }
)


def _terminal_name_node(node: Node | None) -> Node | None:
    """Unwrap dotted, generic, or parenthesized targets to the called name node."""
    while node is not None:
        ntype = node.type
        if ntype in _TERMINAL_NAME_TYPES:
            return node
        if ntype == "attribute":
            node = node.child_by_field_name("attribute")
        elif ntype == "member_expression":
            node = node.child_by_field_name("property")
        elif ntype in ("field_access", "selector_expression", "field_expression"):
            node = node.child_by_field_name("field")
        elif ntype in (
            "scoped_identifier",
            "member_access_expression",
            "qualified_name",
            "qualified_type",
            "member_binding_expression",
        ):
            node = node.child_by_field_name("name")
        elif ntype == "generic_function":
            node = node.child_by_field_name("function")
        elif ntype in (
            "scoped_type_identifier",
            "jsx_namespace_name",
            "conditional_access_expression",
        ):
            named = [c for c in node.children if c.is_named]
            node = named[-1] if named else None
        elif ntype in ("generic_type", "generic_name", "index_expression"):
            named = [c for c in node.children if c.is_named]
            node = named[0] if named else None
        elif ntype in ("parenthesized_expression", "non_null_expression"):
            named = [c for c in node.children if c.is_named]
            node = named[0] if len(named) == 1 else None
        else:
            return None
    return None


def _extract_call_positions(
    root: Node, lines: LineColumns
) -> tuple[set[tuple[int, int]], list[tuple[tuple[int, int], tuple[int, int]]]]:
    """Collect (1-based line, 0-based str col) of call targets and unparsed spans."""
    positions: set[tuple[int, int]] = set()
    uncertain_spans: list[tuple[tuple[int, int], tuple[int, int]]] = []
    pending: list[Node] = [root]
    while pending:
        node = pending.pop()
        ntype = node.type
        target: Node | None = None
        if ntype in ("call", "call_expression", "invocation_expression"):
            target = _terminal_name_node(node.child_by_field_name("function"))
        elif ntype == "new_expression":
            target = _terminal_name_node(node.child_by_field_name("constructor"))
        elif ntype == "decorator":
            named = [c for c in node.children if c.is_named]
            if named and named[0].type not in ("call", "call_expression"):
                target = _terminal_name_node(named[0])
        elif ntype in (
            "jsx_self_closing_element",
            "jsx_opening_element",
            "method_invocation",
            "annotation",
            "marker_annotation",
        ):
            target = _terminal_name_node(node.child_by_field_name("name"))
        elif ntype == "object_creation_expression":
            target = _terminal_name_node(node.child_by_field_name("type"))
        elif ntype == "explicit_constructor_invocation":
            target = _terminal_name_node(node.child_by_field_name("constructor"))
        elif ntype == "type_conversion_expression":
            type_node = node.child_by_field_name("type")
            if type_node is not None and type_node.type == "generic_type":
                target = _terminal_name_node(type_node)
        elif ntype == "macro_invocation":
            target = _terminal_name_node(node.child_by_field_name("macro"))
            for child in node.children:
                if child.type == "token_tree":
                    sr, sb = child.start_point
                    er, eb = child.end_point
                    uncertain_spans.append(
                        ((sr + 1, lines.col(sr, sb)), (er + 1, lines.col(er, eb)))
                    )

        if target is not None:
            row, byte_col = target.start_point
            positions.add((row + 1, lines.col(row, byte_col)))

        for child in node.children:
            if child.is_named:
                pending.append(child)
    return positions, uncertain_spans


class _SourceCallCache:
    """Lazily parse source files with tree-sitter and report unreadable/unparsed files."""

    def __init__(self, repo_root: Path | None) -> None:
        self._repo_root = repo_root
        self._cache: dict[
            str, tuple[set[tuple[int, int]], list[tuple[tuple[int, int], tuple[int, int]]]] | None
        ] = {}
        self.unparsed_files: list[str] = []

    def classify_call(self, file_path: str, line: int, cols: list[int]) -> str:
        if self._repo_root is None:
            return "call"
        if not cols:
            return "uncertain"
        parsed = self._get_positions(file_path)
        if parsed is None:
            return "uncertain"
        positions, uncertain_spans = parsed
        if any((line, col) in positions for col in cols):
            return "call"
        if any(start <= (line, col) <= end for col in cols for start, end in uncertain_spans):
            return "uncertain"
        return "mention"

    def _get_positions(
        self, file_path: str
    ) -> tuple[set[tuple[int, int]], list[tuple[tuple[int, int], tuple[int, int]]]] | None:
        if file_path in self._cache:
            return self._cache[file_path]
        assert self._repo_root is not None
        full_path = self._repo_root / file_path
        try:
            source_bytes = full_path.read_bytes()
        except OSError:
            self._cache[file_path] = None
            self.unparsed_files.append(file_path)
            return None
        parser = _parser_for_suffix(Path(file_path).suffix.lower())
        if parser is None:
            self._cache[file_path] = None
            self.unparsed_files.append(file_path)
            return None
        try:
            tree = parser.parse(source_bytes)
        except Exception:
            self._cache[file_path] = None
            self.unparsed_files.append(file_path)
            return None
        if tree is None or tree.root_node is None or tree.root_node.has_error:
            self._cache[file_path] = None
            self.unparsed_files.append(file_path)
            return None
        lines = LineColumns(source_bytes)
        positions = _extract_call_positions(tree.root_node, lines)
        self._cache[file_path] = positions
        return positions


def _build_constructor_map(
    symbols: dict[str, list[dict[str, Any]]],
) -> dict[tuple[str, str, int, int], _TargetSymbol]:
    """Map constructor symbols (<constructor> / __init__) to their owning class target."""
    classes_by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for sym_list in symbols.values():
        for s in sym_list:
            if s["file_path"] and (s["kind"] or "") in _CONSTRUCTOR_KINDS:
                classes_by_file[s["file_path"]].append(s)

    ctor_map: dict[tuple[str, str, int, int], _TargetSymbol] = {}
    for sym_list in symbols.values():
        for s in sym_list:
            short = _short_name(s["name"] or s["fqname"])
            if short not in _CONSTRUCTOR_NAMES or not s["file_path"]:
                continue
            fp = s["file_path"]
            fqname = s["fqname"]
            candidates: list[dict[str, Any]] = []
            if "." in fqname:
                parent_fq = fqname.rsplit(".", 1)[0]
                candidates = [
                    c
                    for c in symbols.get(parent_fq, ())
                    if c["file_path"] == fp and (c["kind"] or "") in _CONSTRUCTOR_KINDS
                ]
            if not candidates:
                candidates = [
                    c
                    for c in classes_by_file.get(fp, ())
                    if c["start_line"] <= s["start_line"] <= c["end_line"]
                ]
            if not candidates:
                continue
            cls = min(
                candidates,
                key=lambda c: (c["end_line"] - c["start_line"], c["start_line"]),
            )
            ctor_map[(fqname, fp, int(s["start_line"]), int(s["end_line"]))] = _TargetSymbol(
                file_path=cls["file_path"],
                start_line=int(cls["start_line"]),
                end_line=int(cls["end_line"]),
                name=_short_name(cls["name"] or cls["fqname"]),
                kind=cls["kind"] or "class",
            )
    return ctor_map


def _classify_wrong(a_edge: _ResolvedEdge, b_edge: _ResolvedEdge) -> str:
    if any(_is_reexport(t.file_path) for t in a_edge.targets) or any(
        _is_reexport(t.file_path) for t in b_edge.targets
    ):
        return "wrong_target_reexport"
    if any(t.kind == "method" for t in a_edge.targets) or any(
        t.kind == "method" for t in b_edge.targets
    ):
        return "wrong_target_method_on_value"
    return "wrong_target_same_name"


def _classify_missed(a_edge: _ResolvedEdge, b_unresolved: set[tuple[str, int]]) -> str:
    if (a_edge.call_file, a_edge.call_line) in b_unresolved:
        return "missed_no_target_found"
    if any(_is_reexport(t.file_path) for t in a_edge.targets):
        return "missed_reexport"
    if any(t.kind == "method" for t in a_edge.targets):
        return "missed_method_call_on_value"
    if any(t.kind in _CONSTRUCTOR_KINDS for t in a_edge.targets):
        return "missed_constructor_or_class"
    if any(a_edge.call_file != t.file_path for t in a_edge.targets):
        return "missed_cross_file_call"
    return "missed_same_file_call"


def _target_match_score(
    a_target: _TargetSymbol, b_target: _TargetSymbol
) -> tuple[int, int, int] | None:
    if a_target.file_path != b_target.file_path:
        return None
    if a_target.name.lower() != b_target.name.lower():
        return None
    a_contains_b = a_target.start_line <= b_target.start_line <= a_target.end_line
    b_contains_a = b_target.start_line <= a_target.start_line <= b_target.end_line
    if not (a_contains_b or b_contains_a):
        return None
    if a_contains_b and b_contains_a:
        enclosing = min(a_target.span_size, b_target.span_size)
    elif a_contains_b:
        enclosing = a_target.span_size
    else:
        enclosing = b_target.span_size
    return (
        enclosing,
        abs(a_target.start_line - b_target.start_line),
        a_target.span_size + b_target.span_size,
    )


def _edge_match_score(a_edge: _ResolvedEdge, b_edge: _ResolvedEdge) -> tuple[int, int, int] | None:
    best: tuple[int, int, int] | None = None
    for at in a_edge.targets:
        for bt in b_edge.targets:
            score = _target_match_score(at, bt)
            if score is not None and (best is None or score < best):
                best = score
    return best


def _collect_side_edges(
    data: dict[str, Any],
    covered_files: set[str],
    matching_sha_files: set[str],
    *,
    compiler_only: bool,
    lang_files: set[str],
    ctor_map: dict[tuple[str, str, int, int], _TargetSymbol] | None = None,
    source_cache: _SourceCallCache | None = None,
) -> dict[str, Any]:
    in_repo: list[_ResolvedEdge] = []
    seen_keys: set[tuple[str, int, tuple[_TargetSymbol, ...]]] = set()
    outside = 0
    excluded_non_call = 0
    excluded_non_compiler_file = 0
    ambiguous_origin = 0
    mentions = 0
    uncertain = 0

    for edge in data["edges"]:
        fp = edge["file_path"]
        if fp not in lang_files:
            continue
        if edge["edge_kind"] != "call":
            if compiler_only and fp in covered_files:
                excluded_non_call += 1
            continue
        f_rec = data["files"].get(fp)
        if compiler_only and (f_rec is None or f_rec["tier"] != "scip"):
            excluded_non_compiler_file += 1
            continue
        if fp not in covered_files:
            continue
        syms = data["symbols"].get(edge["callee_fqname"], ())
        in_repo_syms = [s for s in syms if s["file_path"]]
        if not in_repo_syms:
            outside += 1
            if compiler_only:
                ambiguous_origin += 1
            continue
        valid_syms = [s for s in in_repo_syms if s["file_path"] in matching_sha_files]
        if not valid_syms:
            continue

        if compiler_only and source_cache is not None:
            cols = data["call_ref_cols"].get((edge["callee_fqname"], fp, edge["line"]), [])
            ref_kind = source_cache.classify_call(fp, edge["line"], cols)
            if ref_kind == "mention":
                mentions += 1
                continue
            if ref_kind == "uncertain":
                uncertain += 1

        target_set: set[_TargetSymbol] = set()
        for s in valid_syms:
            ctor_key = (s["fqname"], s["file_path"], int(s["start_line"]), int(s["end_line"]))
            if ctor_map is not None and ctor_key in ctor_map:
                target_set.add(ctor_map[ctor_key])
            else:
                target_set.add(
                    _TargetSymbol(
                        file_path=s["file_path"],
                        start_line=int(s["start_line"]),
                        end_line=int(s["end_line"]),
                        name=_short_name(s["name"] or edge["callee_fqname"]),
                        kind=s["kind"] or "",
                    )
                )
        targets = tuple(
            sorted(
                target_set,
                key=lambda t: (t.file_path, t.start_line, t.end_line, t.name, t.kind),
            )
        )
        dedup_key = (fp, edge["line"], targets)
        if dedup_key not in seen_keys:
            seen_keys.add(dedup_key)
            in_repo.append(
                _ResolvedEdge(
                    call_file=fp,
                    call_line=edge["line"],
                    targets=targets,
                    caller_fqname=edge["caller_fqname"],
                    callee_fqname=edge["callee_fqname"],
                )
            )

    return {
        "in_repo": in_repo,
        "outside": outside,
        "excluded_non_call": excluded_non_call,
        "excluded_non_compiler_file": excluded_non_compiler_file,
        "ambiguous_origin": ambiguous_origin,
        "mentions": mentions,
        "uncertain": uncertain,
    }


def _match_edges(
    a_edges_all: list[_ResolvedEdge],
    b_edges_all: list[_ResolvedEdge],
    b_unresolved: set[tuple[str, int]],
) -> dict[str, Any]:
    a_by_line: dict[tuple[str, int], list[_ResolvedEdge]] = defaultdict(list)
    b_by_line: dict[tuple[str, int], list[_ResolvedEdge]] = defaultdict(list)
    for e in a_edges_all:
        a_by_line[(e.call_file, e.call_line)].append(e)
    for e in b_edges_all:
        b_by_line[(e.call_file, e.call_line)].append(e)

    matched = wrong = missed = 0
    not_judged_no_compiler_link = 0
    not_judged_other_name = 0
    not_judged_other_name_sites: set[tuple[str, int]] = set()
    mismatch_counts: dict[str, int] = defaultdict(int)
    mismatch_examples: dict[str, set[tuple[str, int]]] = defaultdict(set)

    for site in sorted(set(a_by_line) | set(b_by_line)):
        a_edges = a_by_line.get(site, [])
        b_edges = b_by_line.get(site, [])

        candidate_matches: list[tuple[tuple[int, int, int], int, int]] = []
        for ai, ae in enumerate(a_edges):
            for bi, be in enumerate(b_edges):
                score = _edge_match_score(ae, be)
                if score is not None:
                    candidate_matches.append((score, ai, bi))
        candidate_matches.sort(key=lambda item: (item[0], item[1], item[2]))

        matched_a: set[int] = set()
        matched_b: set[int] = set()
        for _, ai, bi in candidate_matches:
            if ai not in matched_a and bi not in matched_b:
                matched_a.add(ai)
                matched_b.add(bi)
                matched += 1

        unmatched_a = [ae for ai, ae in enumerate(a_edges) if ai not in matched_a]
        unmatched_b = [be for bi, be in enumerate(b_edges) if bi not in matched_b]

        a_by_name: dict[str, list[int]] = defaultdict(list)
        for idx, ae in enumerate(unmatched_a):
            for name in ae.target_names:
                a_by_name[name].append(idx)

        paired_a: set[int] = set()
        unpaired_b: list[_ResolvedEdge] = []
        for be in unmatched_b:
            candidates = [
                idx
                for name in sorted(be.target_names)
                for idx in a_by_name.get(name, ())
                if idx not in paired_a
            ]
            if candidates:
                idx = candidates[0]
                paired_a.add(idx)
                wrong += 1
                kind = _classify_wrong(unmatched_a[idx], be)
                mismatch_counts[kind] += 1
                mismatch_examples[kind].add(site)
            else:
                unpaired_b.append(be)

        has_remaining_unmatched_a = any(idx not in paired_a for idx in range(len(unmatched_a)))
        for _ in unpaired_b:
            if has_remaining_unmatched_a:
                not_judged_other_name += 1
                not_judged_other_name_sites.add(site)
            else:
                not_judged_no_compiler_link += 1

        for idx, ae in enumerate(unmatched_a):
            missed += 1
            if idx not in paired_a:
                kind = _classify_missed(ae, b_unresolved)
                mismatch_counts[kind] += 1
                mismatch_examples[kind].add(site)

    return {
        "matched": matched,
        "wrong": wrong,
        "missed": missed,
        "not_judged_no_compiler_link": not_judged_no_compiler_link,
        "not_judged_other_name": not_judged_other_name,
        "not_judged_other_name_sites": not_judged_other_name_sites,
        "mismatch_counts": mismatch_counts,
        "mismatch_examples": mismatch_examples,
    }


def _score_language(
    lang: str,
    a_data: dict[str, Any],
    b_data: dict[str, Any],
    *,
    a_ctor_map: dict[tuple[str, str, int, int], _TargetSymbol],
    b_ctor_map: dict[tuple[str, str, int, int], _TargetSymbol],
    source_cache: _SourceCallCache | None = None,
) -> dict[str, Any]:
    a_lang = {p for p, f in a_data["files"].items() if f["language"] == lang}
    b_lang = {p for p, f in b_data["files"].items() if f["language"] == lang}
    all_lang_files = a_lang | b_lang
    covered = {
        p
        for p in a_lang & b_lang
        if a_data["files"][p]["tier"] == "scip"
        and a_data["files"][p]["sha256"] == b_data["files"][p]["sha256"]
    }
    matching_sha_files = {
        p
        for p in a_data["files"].keys() & b_data["files"].keys()
        if a_data["files"][p]["sha256"] == b_data["files"][p]["sha256"]
    }
    total_files = len(all_lang_files)
    file_coverage = (len(covered) / total_files) if total_files else 0.0

    unparsed_before = len(source_cache.unparsed_files) if source_cache is not None else 0
    a_side = _collect_side_edges(
        a_data,
        covered,
        matching_sha_files,
        compiler_only=True,
        lang_files=a_lang,
        ctor_map=a_ctor_map,
        source_cache=source_cache,
    )
    b_side = _collect_side_edges(
        b_data,
        covered,
        matching_sha_files,
        compiler_only=False,
        lang_files=b_lang,
        ctor_map=b_ctor_map,
    )
    unparsed_lang = (
        sorted(set(source_cache.unparsed_files[unparsed_before:]))
        if source_cache is not None
        else []
    )

    new_res = _match_edges(a_side["in_repo"], b_side["in_repo"], b_data["unresolved"])

    a_old = _collect_side_edges(
        a_data, covered, matching_sha_files, compiler_only=True, lang_files=a_lang
    )
    b_old = _collect_side_edges(
        b_data, covered, matching_sha_files, compiler_only=False, lang_files=b_lang
    )
    old_res = _match_edges(a_old["in_repo"], b_old["in_repo"], b_data["unresolved"])

    matched = new_res["matched"]
    wrong = new_res["wrong"]
    missed = new_res["missed"]
    not_judged_no_compiler_link = new_res["not_judged_no_compiler_link"]
    not_judged_other_name = new_res["not_judged_other_name"]
    not_judged = not_judged_no_compiler_link + not_judged_other_name
    judged = matched + wrong
    too_low = file_coverage < _COVERAGE_FLOOR
    precision = None if too_low or judged == 0 else round(matched / judged, 4)
    recall = None if too_low or (matched + missed) == 0 else round(matched / (matched + missed), 4)
    old_total = old_res["matched"] + old_res["missed"]
    old_recall = None if too_low or old_total == 0 else round(old_res["matched"] / old_total, 4)

    mismatch_counts = new_res["mismatch_counts"]
    mismatch_examples = new_res["mismatch_examples"]
    mismatches = [
        {
            "kind": kind,
            "count": count,
            "examples": [f"{f}:{ln}" for f, ln in sorted(mismatch_examples[kind])[:3]],
        }
        for kind, count in sorted(mismatch_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ][:10]

    return {
        "files_total": total_files,
        "files_covered": len(covered),
        "file_coverage": round(file_coverage, 4),
        "coverage_too_low": too_low,
        "precision": precision,
        "recall": recall,
        "old_recall": old_recall,
        "matched": matched,
        "judged": judged,
        "wrong": wrong,
        "missed": missed,
        "mentions": a_side["mentions"],
        "uncertain": a_side["uncertain"],
        "unparsed_files": len(unparsed_lang),
        "unparsed_file_examples": unparsed_lang[:5],
        "not_judged": not_judged,
        "not_judged_no_compiler_link": not_judged_no_compiler_link,
        "not_judged_other_name": not_judged_other_name,
        "not_judged_other_name_examples": [
            f"{f}:{ln}" for f, ln in sorted(new_res["not_judged_other_name_sites"])[:3]
        ],
        "outside_repo_compiler": a_side["outside"],
        "outside_repo_fast": b_side["outside"],
        "excluded_non_compiler_file_edges": a_side["excluded_non_compiler_file"],
        "excluded_non_call_edges": a_side["excluded_non_call"],
        "ambiguous_origin_edges": a_side["ambiguous_origin"],
        "mismatches": mismatches,
    }


def compare_indexes(
    compiler_db: Path, fast_db: Path, repo_root: Path | None = None
) -> dict[str, Any]:
    """Compare call edges in a fast-reader index against a SCIP compiler index."""
    a_data = _load_index(compiler_db)
    b_data = _load_index(fast_db)
    a_ctor_map = _build_constructor_map(a_data["symbols"])
    b_ctor_map = _build_constructor_map(b_data["symbols"])
    source_cache = _SourceCallCache(repo_root) if repo_root is not None else None

    langs = sorted(
        {f["language"] for f in a_data["files"].values()}
        | {f["language"] for f in b_data["files"].values()}
    )
    lang_reports = {
        lang: _score_language(
            lang,
            a_data,
            b_data,
            a_ctor_map=a_ctor_map,
            b_ctor_map=b_ctor_map,
            source_cache=source_cache,
        )
        for lang in langs
    }
    origin_notes = [
        "call_edges and references have no tier/origin column; compiler ground truth keeps "
        "only edge_kind='call' in files with tier='scip'.",
    ]
    if repo_root is None:
        origin_notes.append(
            "No --repo provided; compiler call_edges were not filtered for mentions."
        )
    if any(r["ambiguous_origin_edges"] > 0 for r in lang_reports.values()):
        origin_notes.append(
            "External-target calls in tier='scip' files cannot be told apart from merged "
            "fast-reader references (e.g. TypeScript) and are counted separately."
        )
    return {
        "compiler_index": str(compiler_db),
        "fast_index": str(fast_db),
        "origin_notes": origin_notes,
        "languages": lang_reports,
    }


def format_report(report: dict[str, Any]) -> str:
    """Format conformance report deterministically for terminal output."""
    languages = report["languages"]
    if not languages:
        return "No files found in either index database."
    lines: list[str] = []
    for note in report.get("origin_notes", ()):
        lines.append(f"Note: {note}")
    for lang, stats in sorted(languages.items()):
        cov_pct = stats["file_coverage"] * 100.0
        cov_str = f"{stats['files_covered']}/{stats['files_total']} ({cov_pct:.1f}%)"
        if stats["coverage_too_low"]:
            lines.append(f"{lang}: coverage too low [{cov_str}]")
        else:
            prec = "n/a" if stats["precision"] is None else f"{stats['precision'] * 100:.1f}%"
            rec = "n/a" if stats["recall"] is None else f"{stats['recall'] * 100:.1f}%"
            old_rec = (
                "n/a" if stats.get("old_recall") is None else f"{stats['old_recall'] * 100:.1f}%"
            )
            lines.append(
                f"{lang}: coverage={cov_str} precision={prec} recall={rec} old_recall={old_rec} "
                f"matched={stats['matched']} judged={stats['judged']} wrong={stats['wrong']} "
                f"missed={stats['missed']} mentions={stats.get('mentions', 0)} "
                f"uncertain={stats.get('uncertain', 0)} "
                f"not_judged={stats['not_judged']} "
                f"not_judged_no_compiler_link={stats['not_judged_no_compiler_link']} "
                f"not_judged_other_name={stats['not_judged_other_name']} "
                f"outside_repo={stats['outside_repo_compiler']}/{stats['outside_repo_fast']}"
            )
            if stats["not_judged_other_name_examples"]:
                ex = ", ".join(stats["not_judged_other_name_examples"])
                lines.append(f"  not_judged_other_name: {stats['not_judged_other_name']} ({ex})")
        if stats.get("unparsed_files"):
            ex = ", ".join(stats.get("unparsed_file_examples", ()))
            lines.append(f"  unparsed_files: {stats['unparsed_files']} ({ex})")
        if (
            stats["excluded_non_compiler_file_edges"]
            or stats["excluded_non_call_edges"]
            or stats["ambiguous_origin_edges"]
        ):
            lines.append(
                "  origin_filter: "
                f"excluded_non_scip_files={stats['excluded_non_compiler_file_edges']} "
                f"excluded_non_call={stats['excluded_non_call_edges']} "
                f"ambiguous_origin={stats['ambiguous_origin_edges']}"
            )
        for m in stats["mismatches"]:
            ex = ", ".join(m["examples"])
            lines.append(f"  mismatch {m['kind']}: {m['count']} ({ex})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for SCIP vs fast-reader call-edge conformance."""
    parser = argparse.ArgumentParser(description="Compare fast-reader call edges against SCIP.")
    parser.add_argument("--compiler-index", required=True, type=Path, help="Compiler index.db")
    parser.add_argument("--fast-index", required=True, type=Path, help="Fast-reader index.db")
    parser.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Source repository root for tree-sitter call-site verification",
    )
    parser.add_argument("--json", type=Path, default=None, help="Optional JSON output path")
    args = parser.parse_args(argv)
    report = compare_indexes(args.compiler_index, args.fast_index, repo_root=args.repo)
    print(format_report(report))
    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
