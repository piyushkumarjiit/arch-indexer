from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import re
import sqlite3
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from arch_indexer.agent_guide import render_agent_guide
from arch_indexer.assembler import assemble
from arch_indexer.checks.arch import run_check_arch
from arch_indexer.checks.citations import run_check_citations
from arch_indexer.checks.claims import (
    DEFAULT_JUDGES,
    DEFAULT_MAX_PARTIAL,
    run_verify_claims_calibrate,
    run_verify_claims_gate,
    run_verify_claims_plan,
)
from arch_indexer.checks.mermaid import run_check_mermaid
from arch_indexer.checks.pr_check import run_pr_check
from arch_indexer.checks.pr_check_render import format_pr_check_markdown
from arch_indexer.checks.style import run_check_style
from arch_indexer.config import (
    DEFAULT_CHUNK_FILES,
    DEFAULT_DOCS_DIR,
    DEFAULT_MAX_LINES_PER_WORKER,
    DEFAULT_MAX_PARALLEL_UNITS,
    DEFAULT_MAX_SECTIONS_PER_WORKER,
    DEFAULT_MAX_SYMBOLS_PER_WORKER,
    DEFAULT_UNIT_TIMEOUT_SEC,
    RepoCachePaths,
    config_override,
)
from arch_indexer.core.doctor import format_doctor_report, run_doctor
from arch_indexer.dataflow.runner import run_dataflow
from arch_indexer.describe import (
    DEFAULT_TOP_FLOWS,
    run_describe_check,
    run_describe_plan,
)
from arch_indexer.docs_runner import run_docs_generate
from arch_indexer.indexer import run_index
from arch_indexer.init_cmd import format_init_summary, run_init
from arch_indexer.mcp import serve_stdio
from arch_indexer.planner import run_plan
from arch_indexer.query import (
    DEFAULT_FLOW_DEPTH,
    DEFAULT_QUERY_LIMIT,
    DEFAULT_REACH_MAX_CHAINS,
    DEFAULT_REACH_MAX_DEPTH,
    QueryError,
    run_query,
)
from arch_indexer.runtime.collector import (
    DEFAULT_MAX_SPANS,
    DEFAULT_OTLP_HOST,
    DEFAULT_OTLP_PORT,
    RuntimeSpanStore,
    listen_otlp,
)
from arch_indexer.runtime.jaeger import fetch_traces
from arch_indexer.runtime.join import (
    join,
    load_bundle_for_join,
    write_runtime_overlay,
)
from arch_indexer.runtime.otlp import load_otlp_json, load_otlp_proto
from arch_indexer.sarif_export import format_dataflow_sarif, format_pr_check_sarif
from arch_indexer.serve import (
    DEFAULT_POLL_INTERVAL_S,
    DEFAULT_SERVE_HOST,
    DEFAULT_SERVE_PORT,
    serve_viewer,
)
from arch_indexer.store import IndexStore
from arch_indexer.toolchain import (
    DataflowToolMissingError,
    ensure_toolchain,
    format_status_report,
    get_toolchain_status,
    load_toolchain_manifest,
    prime_toolchain,
)

# Exit codes per spec section 7.2
EXIT_OK: int = 0
EXIT_NO_CHANGES: int = 0
EXIT_ERROR: int = 1
EXIT_DELTA_DETECTED: int = 2
EXIT_VALIDATION_FAILED: int = 3
EXIT_TOOLCHAIN_MISSING: int = 4

_LOOKBACK_RE = re.compile(r"^(\d+)([smhd]?)$")
_LOOKBACK_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer value: {value!r}") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def _positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("must be a positive finite number")
    return parsed


def _non_negative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer value: {value!r}") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return parsed


def _handle_pr_check(args: argparse.Namespace) -> int:
    """Run ``arch-indexer pr-check``, write optional outputs, and map exit code."""
    effective_fail_on = "none" if args.advisory else args.fail_on
    try:
        # Indexer progress output must not pollute the rendered stdout formats.
        with contextlib.redirect_stdout(sys.stderr):
            report = run_pr_check(
                args.repo,
                base=args.base,
                head=args.head,
                docs_dir=args.docs_dir,
                extra_forbid=args.forbid,
                offline=args.offline,
                max_depth=args.max_depth,
                tool_version=args.tool_version,
                pr_number=args.pr_number,
                repo_slug=args.repo_slug,
                include_tests=args.include_tests,
                fail_on=effective_fail_on,
            )
        prev_comment_text: str | None = None
        if getattr(args, "prev_comment", None):
            prev_p = Path(args.prev_comment)
            if prev_p.is_file():
                prev_comment_text = prev_p.read_text(encoding="utf-8", errors="replace")
        json_text = json.dumps(report, indent=2)
        md_text = format_pr_check_markdown(report, prev_comment=prev_comment_text)
        sarif_text = (
            format_pr_check_sarif(report) if (args.sarif_out or args.format == "sarif") else None
        )

        if args.json_out:
            out_p = Path(args.json_out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json_text + "\n", encoding="utf-8")
        if args.md_out:
            out_p = Path(args.md_out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(md_text + "\n", encoding="utf-8")
        if args.sarif_out and sarif_text is not None:
            out_p = Path(args.sarif_out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(sarif_text, encoding="utf-8")
    except Exception as e:
        sys.stderr.write(f"Error running pr-check: {e}\n")
        return EXIT_ERROR

    if args.format == "json":
        print(json_text)
    elif args.format == "both":
        print(md_text)
        print()
        print(json_text)
    elif args.format == "sarif":
        sys.stdout.write(sarif_text or "")
    else:
        print(md_text)

    if effective_fail_on != "none" and not report.get("summary", {}).get("passed", True):
        return EXIT_VALIDATION_FAILED
    return EXIT_OK


def _parse_lookback_seconds(value: str) -> int:
    match = _LOOKBACK_RE.match(value.strip().lower())
    if not match:
        raise argparse.ArgumentTypeError(
            f"invalid lookback duration {value!r}; expected e.g. '1h', '30m', '3600s'"
        )
    amount = int(match.group(1))
    unit = match.group(2)
    return amount * _LOOKBACK_UNITS[unit]


def _load_otlp_auto(path: Path) -> tuple[list[Any], str]:
    suffix = path.suffix.lower()
    if suffix in (".pb", ".bin", ".proto"):
        return load_otlp_proto(path), "otlp-proto"
    if suffix in (".json", ".jsonl", ".ndjson"):
        return load_otlp_json(path), "otlp-json"
    raw = path.read_bytes()
    stripped = raw.lstrip()
    if stripped.startswith((b"{", b"[")):
        return load_otlp_json(path), "otlp-json"
    return load_otlp_proto(path), "otlp-proto"


class _ArchArgumentParser(argparse.ArgumentParser):
    """ArgumentParser enforcing cross-argument rules (e.g. ``toolchain ensure`` target)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.query_actions: frozenset[str] = frozenset()

    def parse_known_args(
        self,
        args: Sequence[str] | None = None,
        namespace: argparse.Namespace | None = None,
    ) -> tuple[argparse.Namespace, list[str]]:
        ns, extras = super().parse_known_args(args, namespace)
        if (
            getattr(ns, "command", None) == "toolchain"
            and getattr(ns, "toolchain_action", None) == "ensure"
            and getattr(ns, "repo", None) is None
            and not getattr(ns, "with_tools", None)
        ):
            self.error("the following arguments are required: --repo (or --with)")
        return ns, extras


def _add_config_subparsers(
    target: argparse.ArgumentParser,
    config_parent: argparse.ArgumentParser,
    **kwargs: Any,
) -> Any:
    """Attach ``config_parent`` to every subparser registered on ``target``."""
    sp = target.add_subparsers(**kwargs)
    orig_add = sp.add_parser

    def add_parser(name: str, **pkw: Any) -> argparse.ArgumentParser:
        parents = list(pkw.pop("parents", ()))
        parents.append(config_parent)
        return orig_add(name, parents=parents, **pkw)

    sp.add_parser = add_parser  # type: ignore[method-assign]
    return sp


def build_parser() -> argparse.ArgumentParser:
    """Build CLI parser matching the full command surface in spec section 7.1."""
    parser = _ArchArgumentParser(
        prog="arch-indexer",
        description="Deterministic multi-language architecture indexer and doc generator.",
    )
    parser.add_argument(
        "--config",
        default=None,
        metavar="PATH",
        help="Path to .arch-indexer.toml override (or ARCH_INDEXER_CONFIG)",
    )
    config_parent = argparse.ArgumentParser(add_help=False)
    config_parent.add_argument(
        "--config",
        default=argparse.SUPPRESS,
        metavar="PATH",
        help="Path to .arch-indexer.toml override (or ARCH_INDEXER_CONFIG)",
    )
    subparsers = _add_config_subparsers(parser, config_parent, dest="command", required=True)

    # 1. toolchain
    toolchain_parser = subparsers.add_parser(
        "toolchain", help="Toolchain management (status & ensure)"
    )
    toolchain_sub = _add_config_subparsers(
        toolchain_parser, config_parent, dest="toolchain_action", required=True
    )
    java_min = load_toolchain_manifest()["runtimes"]["java_min_version"]

    # toolchain status
    tc_status = toolchain_sub.add_parser("status", help="Inspect resolved runtimes and toolchain")
    tc_status.add_argument("--repo", required=True, help="Target repository path")
    tc_status.add_argument("--cache-dir", default=None, help="Cache directory override")

    # toolchain ensure
    tc_ensure = toolchain_sub.add_parser("ensure", help="Install missing pinned indexers")
    tc_ensure.add_argument(
        "--repo",
        default=None,
        help="Target repository path (required unless --with is specified)",
    )
    tc_ensure.add_argument("--cache-dir", default=None, help="Cache directory override")
    tc_ensure.add_argument(
        "--with",
        dest="with_tools",
        action="append",
        choices=["opengrep", "joern"],
        default=None,
        help="Install optional deep dataflow engine(s) into the cache",
    )
    tc_ensure.add_argument(
        "--fetch-runtime",
        action="store_true",
        default=False,
        help=(
            "Fetch the pinned Temurin JDK (min java "
            f"{java_min}) into <cache>/runtimes/ when host java is missing or too old, "
            "Apache Maven when the repo has a pom.xml and host mvn is missing, and "
            "Gradle when the repo has Gradle build files without ./gradlew and host gradle "
            "is missing (Java repos only). Only "
            "this flag downloads; an already fetched runtime is reused and "
            "reported without it"
        ),
    )

    # toolchain prime
    tc_prime = toolchain_sub.add_parser(
        "prime",
        help="Prime the local Maven or Gradle cache (online) so index --offline can build",
    )
    tc_prime.add_argument("--repo", required=True, help="Target repository path")
    tc_prime.add_argument("--cache-dir", default=None, help="Cache directory override")
    tc_prime.add_argument(
        "--fetch-runtime",
        action="store_true",
        default=False,
        help="Fetch the pinned portable JDK/Maven/Gradle when the host ones are missing or too old",
    )
    tc_prime.add_argument(
        "--maven-arg",
        action="append",
        dest="maven_args",
        default=None,
        metavar="ARG",
        help="Extra Maven argument (repeatable; use '=' when it starts with '-')",
    )
    tc_prime.add_argument(
        "--gradle-arg",
        action="append",
        dest="gradle_args",
        default=None,
        metavar="ARG",
        help="Extra Gradle argument (repeatable; use '=' when it starts with '-')",
    )

    # 2. index
    index_parser = subparsers.add_parser("index", help="Deterministic indexing and delta detection")
    index_parser.add_argument("repo", help="Target repository path")
    index_parser.add_argument(
        "--offline", action="store_true", default=False, help="Run completely offline"
    )
    index_parser.add_argument(
        "--tier2-only",
        action="store_true",
        default=False,
        help="Skip all Tier 1 compiler/SCIP indexers and use Tier 2 tree-sitter only",
    )
    index_parser.add_argument(
        "--fetch-runtime",
        action="store_true",
        default=False,
        help=(
            "With automatic toolchain ensure, also fetch portable JDK/Maven/Gradle runtimes "
            "when host runtimes are missing or too old"
        ),
    )
    index_parser.add_argument(
        "--maven-arg",
        action="append",
        dest="maven_args",
        default=None,
        metavar="ARG",
        help=(
            "Extra argument passed to Maven by scip-java after '--' (repeatable; use '=' "
            "when the argument starts with '-', e.g. --maven-arg=-Dmaven.repo.local=/path/.m2)"
        ),
    )
    index_parser.add_argument(
        "--maven-reactor",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Index a multi-module Maven repository with one scip-java run at the reactor root "
            "instead of one per module (auto-enabled when a multi-module pom.xml is detected; "
            "pass --no-maven-reactor to disable)"
        ),
    )
    index_parser.add_argument(
        "--maven-online",
        action="store_true",
        default=False,
        help=(
            "Do not pass Maven's offline flag (-o), so scip-java can resolve artifacts "
            "from a remote repository"
        ),
    )
    index_parser.add_argument(
        "--gradle-arg",
        action="append",
        dest="gradle_args",
        default=None,
        metavar="ARG",
        help=(
            "Extra argument passed to Gradle by scip-java after '--' (repeatable; use '=' "
            "when the argument starts with '-', e.g. --gradle-arg=--refresh-dependencies)"
        ),
    )
    index_parser.add_argument(
        "--gradle-online",
        action="store_true",
        default=False,
        help=(
            "Do not pass Gradle's --offline flag, so scip-java can resolve artifacts "
            "from a remote repository"
        ),
    )
    index_parser.add_argument(
        "--strict-tier1",
        action="store_true",
        default=False,
        help="With --offline, exit 4 if a Tier 1 indexer is unavailable",
    )
    index_parser.add_argument(
        "--strict-tier1-any",
        action="store_true",
        default=False,
        help=(
            "Exit 4 if any unit with a Tier 1 indexer falls back to Tier 2, for any reason, "
            "online or offline; index.db is left untouched"
        ),
    )
    index_parser.add_argument(
        "--force-full",
        action="store_true",
        default=False,
        help="Force full indexing ignoring delta",
    )
    index_parser.add_argument(
        "--node-max-heap-mb",
        type=int,
        default=None,
        help="Node max heap in MB",
    )
    index_parser.add_argument(
        "--jvm-max-heap-mb",
        type=int,
        default=None,
        help="JVM max heap in MB",
    )
    index_parser.add_argument(
        "--unit-timeout-sec",
        type=int,
        default=DEFAULT_UNIT_TIMEOUT_SEC,
        help="Timeout in seconds per index unit",
    )
    index_parser.add_argument(
        "--max-parallel-units",
        type=_positive_int,
        default=DEFAULT_MAX_PARALLEL_UNITS,
        help="Maximum number of Tier 1 units to index concurrently",
    )
    index_parser.add_argument(
        "--chunk-files",
        type=_positive_int,
        default=DEFAULT_CHUNK_FILES,
        help="Accepted for compatibility; indexing units are never split by file count "
        "(chunking would drop cross-chunk call edges)",
    )
    index_parser.add_argument(
        "--docs-dir",
        default=DEFAULT_DOCS_DIR,
        help="Docs directory to read sections from and relocate citations in",
    )
    index_parser.add_argument(
        "--auto-relocate-citations",
        action="store_true",
        default=False,
        help=(
            "Repair shifted line citations and regenerate the AUTO-DIAGRAM blocks "
            "that drifted from the freshly exported graph"
        ),
    )
    index_parser.add_argument(
        "--include-tests",
        action="store_true",
        default=False,
        help=(
            "Treat test files as architecture too (modules, packets, entrypoints, diagrams); "
            "tests are always indexed for query def/refs"
        ),
    )
    index_parser.add_argument(
        "--module-depth",
        type=_positive_int,
        default=None,
        help=(
            "Fix architecture modules to the first N package segments instead of splitting "
            "adaptively by size (overrides [modules] depth in .arch-indexer.toml)"
        ),
    )
    index_parser.add_argument(
        "--viewer",
        choices=["v2", "v1"],
        default="v2",
        help="Viewer HTML generator to use (default: v2)",
    )
    index_parser.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 3. query
    query_parser = subparsers.add_parser("query", help="Local 0-overhead agent query CLI")
    query_parser.add_argument(
        "repo",
        nargs="?",
        default=".",
        help=(
            "Target repository path (default: current directory); the index is discovered "
            "from the nearest indexed ancestor"
        ),
    )
    query_sub = _add_config_subparsers(
        query_parser, config_parent, dest="query_action", required=True
    )

    # query def
    q_def = query_sub.add_parser("def", help="Find definition of a symbol")
    q_def.add_argument(
        "symbol",
        help="Symbol name to query (fqname, Owner#member, Owner::member, name(args), or path:line)",
    )
    q_def.add_argument("--json", action="store_true", help="Emit JSON instead of text rows")
    q_def.add_argument("--cache-dir", default=None, help="Cache directory override")

    # query refs
    q_refs = query_sub.add_parser("refs", help="Find references to a symbol")
    q_refs.add_argument(
        "symbol",
        help="Symbol name to query (fqname, Owner#member, Owner::member, name(args), or path:line)",
    )
    q_refs.add_argument(
        "--limit",
        type=_positive_int,
        default=DEFAULT_QUERY_LIMIT,
        help="Maximum references to return",
    )
    q_refs.add_argument(
        "--include-tests",
        action="store_true",
        default=False,
        help="Include references located in test files",
    )
    q_refs.add_argument(
        "--kind",
        default=None,
        help=(
            "Comma-separated reference kinds to include "
            "(call,read,write,type,import, or all; default: all except import)"
        ),
    )
    q_refs.add_argument(
        "--no-members",
        action="store_true",
        default=False,
        help="Do not expand class/interface call references to members",
    )
    q_refs.add_argument(
        "--via-dispatch",
        action="store_true",
        default=False,
        help="Include references to overridden methods and supertype declarations",
    )
    q_refs.add_argument("--json", action="store_true", help="Emit JSON instead of text rows")
    q_refs.add_argument("--cache-dir", default=None, help="Cache directory override")

    # query file-symbols
    q_file = query_sub.add_parser("file-symbols", help="List symbols defined in a file")
    q_file.add_argument("rel_path", help="Relative file path")
    q_file.add_argument("--json", action="store_true", help="Emit JSON instead of text rows")
    q_file.add_argument("--cache-dir", default=None, help="Cache directory override")

    # query entrypoints
    q_entry = query_sub.add_parser("entrypoints", help="List discovered entrypoints")
    q_entry.add_argument("--module", default=None, help="Optional module filter")
    q_entry.add_argument(
        "--limit",
        type=_positive_int,
        default=DEFAULT_QUERY_LIMIT,
        help="Maximum entrypoints to return",
    )
    q_entry.add_argument(
        "--kind",
        default=None,
        help="Comma-separated entrypoint kinds to include (e.g. http,job,event)",
    )
    q_entry.add_argument(
        "--grep",
        default=None,
        help="Case-insensitive substring filter on route, name or symbol",
    )
    q_entry.add_argument(
        "--include-tests",
        action="store_true",
        default=False,
        help="Include entrypoints discovered in test files",
    )
    q_entry.add_argument("--json", action="store_true", help="Emit JSON instead of text rows")
    q_entry.add_argument("--cache-dir", default=None, help="Cache directory override")

    # query units
    q_units = query_sub.add_parser(
        "units", help="List indexing units with tier, fallback reason and message"
    )
    q_units.add_argument("--json", action="store_true", help="Emit JSON instead of text rows")
    q_units.add_argument("--cache-dir", default=None, help="Cache directory override")

    # query coverage
    q_cov = query_sub.add_parser(
        "coverage", help="List manifest-vs-route framework coverage diagnostics"
    )
    q_cov.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Docs directory containing graph.json"
    )
    q_cov.add_argument("--json", action="store_true", help="Emit JSON instead of text rows")

    # query frameworks
    q_fw = query_sub.add_parser(
        "frameworks", help="List supported frameworks across plugins, IDL sources, and rule packs"
    )
    q_fw.add_argument(
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output format (default: text)",
    )

    # query module-summary
    q_mod = query_sub.add_parser("module-summary", help="Summarize module contents and flows")
    q_mod.add_argument("module", help="Module identifier")
    q_mod.add_argument(
        "--section",
        choices=["files", "symbols", "entrypoints", "all"],
        default=None,
        help="Section to list (default: bounded summary)",
    )
    q_mod.add_argument(
        "--limit",
        type=_positive_int,
        default=DEFAULT_QUERY_LIMIT,
        help="Maximum rows per listed section",
    )
    q_mod.add_argument(
        "--include-tests",
        action="store_true",
        default=False,
        help="Include test files in the module summary",
    )
    q_mod.add_argument("--json", action="store_true", help="Emit JSON instead of text rows")
    q_mod.add_argument("--cache-dir", default=None, help="Cache directory override")

    # query flow-trace
    q_trace = query_sub.add_parser("flow-trace", help="Trace control/data flow from an entrypoint")
    q_trace.add_argument("entrypoint_id", help="Entrypoint id from the entrypoints query")
    q_trace.add_argument(
        "--depth",
        type=_positive_int,
        default=DEFAULT_FLOW_DEPTH,
        help="Maximum call depth to follow",
    )
    q_trace.add_argument(
        "--include-tests",
        action="store_true",
        default=False,
        help="Include calls made from test files in the trace",
    )
    q_trace.add_argument("--json", action="store_true", help="Emit JSON instead of text rows")
    q_trace.add_argument("--cache-dir", default=None, help="Cache directory override")

    # query reach
    q_reach = query_sub.add_parser(
        "reach", help="Find entrypoints reaching a target symbol (reverse call graph)"
    )
    q_reach.add_argument(
        "symbol",
        help="Symbol name to query (fqname, Owner#member, Owner::member, name(args), or path:line)",
    )
    q_reach.add_argument(
        "--max-depth",
        type=_non_negative_int,
        default=DEFAULT_REACH_MAX_DEPTH,
        help="Maximum reverse call depth to follow",
    )
    q_reach.add_argument(
        "--max-chains",
        type=_positive_int,
        default=DEFAULT_REACH_MAX_CHAINS,
        help="Maximum entrypoint chains to return",
    )
    q_reach.add_argument(
        "--kinds",
        default=None,
        help="Comma-separated entrypoint kinds to include (e.g. http,job,event)",
    )
    q_reach.add_argument(
        "--include-tests",
        action="store_true",
        default=False,
        help="Include test files and test entrypoints in reachability",
    )
    q_reach.add_argument("--json", action="store_true", help="Emit JSON instead of text rows")
    q_reach.add_argument("--cache-dir", default=None, help="Cache directory override")

    # query arch-map
    q_map = query_sub.add_parser(
        "arch-map", help="Emit a deterministic, token-budgeted architecture map"
    )
    q_map.add_argument(
        "--max-tokens",
        type=_positive_int,
        default=2000,
        help="Token budget (200..16000, default: 2000)",
    )
    q_map.add_argument(
        "--focus",
        default=None,
        help="Filter to modules, parts, or file paths matching prefix",
    )
    q_map.add_argument(
        "--include-tests",
        action="store_true",
        default=False,
        help="Include test files and test entrypoints",
    )
    q_map.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Docs directory containing graph.json"
    )
    q_map.add_argument("--cache-dir", default=None, help="Cache directory override")
    q_map.add_argument("--json", action="store_true", help="Emit JSON instead of compact text")

    # query inventory
    q_inv = query_sub.add_parser(
        "inventory",
        help="List deterministic AppSec route, auth, data-store, and sink inventory",
    )
    q_inv.add_argument(
        "--kind",
        default=None,
        help="Comma-separated entrypoint kinds to include (e.g. http,job,event)",
    )
    q_inv.add_argument(
        "--unauthenticated-only",
        action="store_true",
        default=False,
        help="Only include unauthenticated entrypoints",
    )
    q_inv.add_argument(
        "--mutating-only",
        action="store_true",
        default=False,
        help="Only include mutating HTTP methods (POST, PUT, PATCH, DELETE)",
    )
    q_inv.add_argument(
        "--datastore",
        default=None,
        help="Filter to entrypoints reaching a specific data-store boundary ID (ds:...)",
    )
    q_inv.add_argument(
        "--max-depth",
        type=_non_negative_int,
        default=6,
        help="Maximum forward call-graph depth for boundary reachability (default: 6)",
    )
    q_inv.add_argument(
        "--format",
        choices=["text", "json", "csv"],
        default="text",
        help="Output format (default: text)",
    )
    q_inv.add_argument(
        "--limit",
        type=_positive_int,
        default=DEFAULT_QUERY_LIMIT,
        help="Maximum inventory rows to return",
    )
    q_inv.add_argument(
        "--include-tests",
        action="store_true",
        default=False,
        help="Include entrypoints discovered in test files",
    )
    q_inv.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Docs directory containing graph.json"
    )
    q_inv.add_argument("--cache-dir", default=None, help="Cache directory override")

    # query search
    q_search = query_sub.add_parser(
        "search",
        help="Search symbols, docstrings, comments, and file paths (BM25)",
    )
    q_search.add_argument("query", help="Natural-language or keyword search query")
    q_search.add_argument(
        "--limit",
        type=_positive_int,
        default=20,
        help="Maximum search results to return (default: 20)",
    )
    q_search.add_argument(
        "--kind",
        default=None,
        help="Comma-separated kinds to include (e.g. function,class,comment,file)",
    )
    q_search.add_argument(
        "--include-tests",
        action="store_true",
        default=False,
        help="Include matches located in test files",
    )
    q_search.add_argument("--json", action="store_true", help="Emit JSON instead of text rows")
    q_search.add_argument("--cache-dir", default=None, help="Cache directory override")
    parser.query_actions = frozenset(query_sub.choices)

    # 4. plan
    plan_parser = subparsers.add_parser("plan", help="Bounded worker planning")
    plan_parser.add_argument("repo", help="Target repository path")
    plan_parser.add_argument(
        "--by",
        choices=["parts", "modules"],
        default=None,
        help="Planning axis (default: parts when >=2 parts exist, modules otherwise)",
    )
    plan_parser.add_argument(
        "--max-lines-per-worker",
        type=int,
        default=DEFAULT_MAX_LINES_PER_WORKER,
        help="Max lines per worker packet",
    )
    plan_parser.add_argument(
        "--max-symbols-per-worker",
        type=int,
        default=DEFAULT_MAX_SYMBOLS_PER_WORKER,
        help="Max symbols per worker packet",
    )
    plan_parser.add_argument(
        "--max-sections-per-worker",
        type=int,
        default=DEFAULT_MAX_SECTIONS_PER_WORKER,
        help="Max sections per worker packet",
    )
    plan_parser.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 5. assemble
    assemble_parser = subparsers.add_parser(
        "assemble", help="Deterministic section merger & diagram injector"
    )
    assemble_parser.add_argument("repo", help="Target repository path")
    assemble_parser.add_argument("--drafts-dir", required=True, help="Directory containing drafts")
    assemble_parser.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Target docs output directory"
    )
    assemble_parser.add_argument(
        "--diagrams",
        default=None,
        help="Path to JSON file containing diagram id -> mermaid text mapping",
    )
    assemble_parser.add_argument(
        "--remove-slice",
        action="append",
        dest="remove_slices",
        default=None,
        metavar="PACKET_ID",
        help="Delete the slice of this packet id from the canonical docs (repeatable)",
    )
    assemble_parser.add_argument(
        "--style-gate",
        choices=("off", "advisory", "error"),
        default=None,
        help="Style gate mode: off, advisory, or error (overrides [style] gate)",
    )
    assemble_parser.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 6. check-citations
    cite_parser = subparsers.add_parser("check-citations", help="Verify footnote citations")
    cite_parser.add_argument("repo", help="Target repository path")
    cite_parser.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Target docs output directory"
    )
    cite_parser.add_argument(
        "--file",
        action="append",
        dest="files",
        default=None,
        help="Check only specified file(s) instead of canonical docs (repeatable)",
    )
    cite_parser.add_argument(
        "--format", choices=["json", "text"], default="text", help="Output format"
    )
    cite_parser.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 7. check-mermaid
    mermaid_parser = subparsers.add_parser(
        "check-mermaid", help="Validate Mermaid syntax and AUTO-DIAGRAM blocks"
    )
    mermaid_parser.add_argument("repo", help="Target repository path")
    mermaid_parser.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Target docs output directory"
    )
    mermaid_parser.add_argument(
        "--format", choices=["json", "text"], default="text", help="Output format"
    )
    mermaid_parser.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 7b. check-arch
    arch_parser = subparsers.add_parser(
        "check-arch",
        help="Check graph for dependency cycles, dead modules, orphan entrypoints, and rules",
    )
    arch_parser.add_argument("repo", help="Target repository path")
    arch_parser.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Target docs output directory"
    )
    arch_parser.add_argument(
        "--forbid",
        action="append",
        dest="forbid",
        default=None,
        metavar="RULE",
        help="Additional forbidden dependency rule ('<source> -> <target>', repeatable)",
    )
    arch_parser.add_argument(
        "--format", choices=["json", "text", "sarif"], default="text", help="Output format"
    )
    arch_parser.add_argument(
        "--fail-on",
        choices=["all", "rules", "sccs", "none"],
        default="all",
        help="Exit non-zero only on selected violation categories (default: all)",
    )
    arch_parser.add_argument(
        "--advisory",
        action="store_true",
        default=False,
        help="Alias for --fail-on none (report violations without failing exit code)",
    )
    arch_parser.add_argument(
        "--ai-audit",
        action="store_true",
        default=False,
        help=(
            "Include AI-code audit diagnostics "
            "(dead FE routes, unwired handlers, noise-filtered violations)"
        ),
    )
    arch_parser.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 7c. check-style
    style_p = subparsers.add_parser("check-style", help="Check docs against clear-writing rules")
    style_p.add_argument("repo", help="Target repository path")
    style_p.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Target docs output directory"
    )
    style_p.add_argument(
        "--file", action="append", dest="files", default=None, help="Check file(s)"
    )
    style_p.add_argument(
        "--include-descriptions", action="store_true", default=False, help="Check descriptions.json"
    )
    style_p.add_argument("--format", choices=["json", "text"], default="text", help="Output format")
    style_p.add_argument(
        "--max-pct",
        action="append",
        dest="max_pct",
        default=None,
        metavar="RULE=VAL",
        help="Override max_pct",
    )
    style_p.add_argument(
        "--min-units", type=int, default=None, help="Min units for percentage rules"
    )
    style_p.add_argument(
        "--advisory", action="store_true", default=False, help="Always exit 0 on findings"
    )
    style_p.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 7d. pr-check
    pr_p = subparsers.add_parser(
        "pr-check",
        help="Base-vs-head architectural diff, blast radius, and PR comment output",
    )
    pr_p.add_argument("repo", help="Target repository path")
    pr_p.add_argument("--base", required=True, help="Base git ref")
    pr_p.add_argument("--head", default="HEAD", help="Head git ref (must match checked-out HEAD)")
    pr_p.add_argument(
        "--docs-dir",
        default=DEFAULT_DOCS_DIR,
        help="Relative docs directory (read-only for overview.json)",
    )
    pr_p.add_argument(
        "--forbid",
        action="append",
        dest="forbid",
        default=None,
        metavar="RULE",
        help="Forbidden dependency rule ('<source> -> <target>', repeatable)",
    )
    pr_p.add_argument(
        "--format",
        choices=["json", "markdown", "both", "sarif"],
        default="markdown",
        help="Stdout output format (default: markdown)",
    )
    pr_p.add_argument("--json-out", default=None, help="Write pr-check-report.v1.json to path")
    pr_p.add_argument("--md-out", default=None, help="Write PR comment Markdown to path")
    pr_p.add_argument("--sarif-out", default=None, help="Write SARIF 2.1.0 report to path")
    pr_p.add_argument(
        "--prev-comment",
        default=None,
        help="Optional path to previous PR comment Markdown for finding history",
    )
    pr_p.add_argument(
        "--fail-on",
        choices=["none", "high", "medium", "all"],
        default="none",
        help="Severity threshold to fail on (default: none)",
    )
    pr_p.add_argument(
        "--advisory",
        action="store_true",
        default=False,
        help="Alias for --fail-on none",
    )
    pr_p.add_argument(
        "--offline",
        action="store_true",
        default=False,
        help="Force Tier-2 tree-sitter indexing",
    )
    pr_p.add_argument(
        "--max-depth",
        type=int,
        default=4,
        help="Blast radius BFS depth (default: 4, range: 0..12)",
    )
    pr_p.add_argument("--tool-version", default=None, help="Optional tool version override")
    pr_p.add_argument("--pr-number", type=int, default=None, help="Optional PR number metadata")
    pr_p.add_argument("--repo-slug", default=None, help="Optional owner/name repo slug")
    pr_p.add_argument(
        "--include-tests",
        action="store_true",
        default=False,
        help="Include test files in indexing and blast radius",
    )

    # 8. describe
    describe_parser = subparsers.add_parser(
        "describe", help="Plan and validate plain-language descriptions"
    )
    describe_sub = _add_config_subparsers(
        describe_parser, config_parent, dest="describe_action", required=True
    )

    desc_plan = describe_sub.add_parser(
        "plan", help="Plan bounded description packets for parts, groups, boundaries, and flows"
    )
    desc_plan.add_argument("repo", help="Target repository path")
    desc_plan.add_argument(
        "--top-flows",
        type=_positive_int,
        default=DEFAULT_TOP_FLOWS,
        help="Number of top boundary-reaching flows to include (default: 10)",
    )
    desc_plan.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Docs directory containing arch/overview.json"
    )
    desc_plan.add_argument("--cache-dir", default=None, help="Cache directory override")
    desc_plan.add_argument("--out", default=None, help="Output path for describe-plan.json")

    desc_check = describe_sub.add_parser(
        "check", help="Validate descriptions.json and emit descriptions.js on pass"
    )
    desc_check.add_argument("repo", help="Target repository path")
    desc_check.add_argument(
        "--input",
        default=None,
        help="Descriptions JSON path (default: <docs-dir>/arch/descriptions.json)",
    )
    desc_check.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Docs directory containing arch/overview.json"
    )
    desc_check.add_argument(
        "--format", choices=["json", "text"], default="text", help="Output format"
    )
    desc_check.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 9. verify-claims
    claims_parser = subparsers.add_parser(
        "verify-claims", help="Cross-model claim planning and verification gate"
    )
    claims_sub = _add_config_subparsers(
        claims_parser, config_parent, dest="claims_action", required=True
    )

    claims_plan = claims_sub.add_parser(
        "plan", help="Extract footnoted claims and description claims with capped code spans"
    )
    claims_plan.add_argument("repo", help="Target repository path")
    claims_plan.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Target docs output directory"
    )
    claims_plan.add_argument(
        "--descriptions", default=None, help="Optional path to descriptions.json"
    )
    claims_plan.add_argument("--cache-dir", default=None, help="Cache directory override")
    claims_plan.add_argument("--out", default=None, help="Output path for claims-plan.json")

    claims_gate = claims_sub.add_parser(
        "gate", help="Gate docs and descriptions using independent judge verdict JSONL(s)"
    )
    claims_gate.add_argument("repo", help="Target repository path")
    claims_gate.add_argument(
        "--verdicts",
        action="append",
        required=True,
        help="Path to judge verdicts JSONL (repeatable for multi-judge consensus)",
    )
    claims_gate.add_argument(
        "--writer-model", required=True, help="Model ID that authored the docs/descriptions"
    )
    claims_gate.add_argument(
        "--judge-model",
        default=None,
        help="Judge model ID when verdict rows omit judge_model",
    )
    claims_gate.add_argument(
        "--writer-family",
        default=None,
        help=(
            "Model family for names the mapping cannot recognize "
            "(required for an unrecognized --writer-model)"
        ),
    )
    claims_gate.add_argument(
        "--judge-family",
        default=None,
        help=(
            "Model family for names the mapping cannot recognize "
            "(required for unrecognized judge models)"
        ),
    )
    claims_gate.add_argument(
        "--plan",
        default=None,
        help="Claims plan path (default: <cache>/claims-plan.json from 'verify-claims plan')",
    )
    claims_gate.add_argument(
        "--descriptions",
        default=None,
        help="Optional path to descriptions.json for verified_by write-back",
    )
    claims_gate.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Target docs output directory"
    )
    claims_gate.add_argument("--cache-dir", default=None, help="Cache directory override")
    claims_gate.add_argument(
        "--judges",
        type=_positive_int,
        default=DEFAULT_JUDGES,
        help="Number of judges for majority quorum (default: 1)",
    )
    claims_gate.add_argument(
        "--max-partial",
        type=float,
        default=DEFAULT_MAX_PARTIAL,
        help="Maximum allowed (partial + bad-citation) fraction (default: 0.05)",
    )
    claims_gate.add_argument(
        "--format", choices=["json", "text"], default="text", help="Output format"
    )

    claims_cal = claims_sub.add_parser(
        "calibrate", help="Validate judge verdicts against a seeded calibration fixture"
    )
    claims_cal.add_argument("--ground-truth", required=True, help="Calibration ground-truth JSON")
    claims_cal.add_argument("--verdicts", required=True, help="Judge verdicts JSONL")
    claims_cal.add_argument(
        "--doc-count", type=_positive_int, default=None, help="Document count for density"
    )
    claims_cal.add_argument("--min-precision", type=float, default=0.90, help="Min precision")
    claims_cal.add_argument("--min-recall", type=float, default=0.90, help="Min recall")
    claims_cal.add_argument("--format", choices=["json", "text"], default="text", help="Output")

    # 8. trace
    trace_parser = subparsers.add_parser(
        "trace", help="Ingest OTLP or Jaeger traces into a runtime overlay"
    )
    trace_sub = _add_config_subparsers(
        trace_parser, config_parent, dest="trace_action", required=True
    )
    trace_ingest = trace_sub.add_parser(
        "ingest", help="Join OTLP/Jaeger spans onto docs/arch bundle"
    )
    trace_ingest.add_argument("repo", help="Target repository path")
    trace_src = trace_ingest.add_mutually_exclusive_group(required=True)
    trace_src.add_argument("--otlp-file", default=None, help="OTLP JSON or protobuf file path")
    trace_src.add_argument(
        "--collector-file", default=None, help="OTel Collector file-exporter JSON/JSONL path"
    )
    trace_src.add_argument("--jaeger", default=None, help="Jaeger v2 base URL (read-only GET)")
    trace_src.add_argument(
        "--from-runtime-db",
        action="store_true",
        default=False,
        help="Read secret-masked spans from local runtime.db",
    )
    trace_ingest.add_argument("--service", default=None, help="Service name for --jaeger query")
    trace_ingest.add_argument(
        "--lookback",
        type=_parse_lookback_seconds,
        default=3600,
        help="Lookback window for --jaeger (e.g. 1h, 30m, 3600s; default: 1h)",
    )
    trace_ingest.add_argument(
        "--limit",
        type=_positive_int,
        default=200,
        help="Maximum traces to fetch from Jaeger (default: 200)",
    )
    trace_ingest.add_argument(
        "--path-prefix-map",
        action="append",
        dest="path_prefix_map",
        default=None,
        metavar="SRC=DST",
        help="Map instrumented container file prefix to repo path (repeatable)",
    )
    trace_ingest.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Target docs output directory"
    )
    trace_ingest.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 8b. debug
    debug_parser = subparsers.add_parser(
        "debug", help="Passive local OTLP runtime telemetry collector"
    )
    debug_sub = _add_config_subparsers(
        debug_parser, config_parent, dest="debug_action", required=True
    )
    debug_listen = debug_sub.add_parser(
        "listen", help="Listen for local OTLP/HTTP traces or ingest NDJSON"
    )
    debug_listen.add_argument("repo", nargs="?", default=".", help="Target repository path")
    debug_listen.add_argument(
        "--host", default=DEFAULT_OTLP_HOST, help=f"Bind host (default: {DEFAULT_OTLP_HOST})"
    )
    debug_listen.add_argument(
        "--port",
        type=_non_negative_int,
        default=DEFAULT_OTLP_PORT,
        help=f"Bind port (default: {DEFAULT_OTLP_PORT})",
    )
    debug_listen.add_argument("--ndjson", default=None, help="NDJSON trace file to ingest")
    debug_listen.add_argument(
        "--once",
        action="store_true",
        default=False,
        help="Ingest --ndjson and exit without starting HTTP listener",
    )
    debug_listen.add_argument(
        "--max-spans",
        type=_positive_int,
        default=DEFAULT_MAX_SPANS,
        help=f"Maximum spans retained in runtime.db (default: {DEFAULT_MAX_SPANS})",
    )
    debug_listen.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 9. serve (spec §6.3, §7.1: optional read-only localhost HTTP server)
    serve_parser = subparsers.add_parser(
        "serve", help="Optional read-only localhost HTTP server for live overlay polling"
    )
    serve_parser.add_argument("repo", help="Target repository path")
    serve_parser.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Target docs output directory"
    )
    serve_parser.add_argument(
        "--host", default=DEFAULT_SERVE_HOST, help=f"Bind host (default: {DEFAULT_SERVE_HOST})"
    )
    serve_parser.add_argument(
        "--port",
        type=_non_negative_int,
        default=DEFAULT_SERVE_PORT,
        help=f"Bind port (default: {DEFAULT_SERVE_PORT})",
    )
    serve_parser.add_argument(
        "--jaeger", default=None, help="Optional Jaeger v2 URL to poll read-only in memory"
    )
    serve_parser.add_argument(
        "--from-runtime-db",
        action="store_true",
        default=False,
        help="Poll local runtime.db for live OTLP overlay (auto-detected when omitted)",
    )
    serve_parser.add_argument(
        "--service", default=None, help="Service name for --jaeger or --from-runtime-db polling"
    )
    serve_parser.add_argument(
        "--lookback",
        type=_parse_lookback_seconds,
        default=3600,
        help="Lookback window for --jaeger polling (default: 1h)",
    )
    serve_parser.add_argument(
        "--limit",
        type=_positive_int,
        default=200,
        help="Maximum traces to fetch per Jaeger poll (default: 200)",
    )
    serve_parser.add_argument(
        "--poll-interval",
        type=_positive_float,
        default=None,
        help=(
            "Live overlay poll interval in seconds "
            f"(default: {DEFAULT_POLL_INTERVAL_S}s for Jaeger, 0.5s for runtime.db)"
        ),
    )
    serve_parser.add_argument(
        "--path-prefix-map",
        action="append",
        dest="path_prefix_map",
        default=None,
        metavar="SRC=DST",
        help="Map instrumented container file prefix to repo path (repeatable)",
    )
    serve_parser.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 10. dataflow (opt-in deep dataflow; spec §7.1)
    df_parser = subparsers.add_parser(
        "dataflow", help="Run opt-in deep taint/dataflow analysis over indexed entrypoints"
    )
    df_parser.add_argument("repo", help="Target repository path")
    df_parser.add_argument(
        "--engine",
        choices=["opengrep", "joern"],
        default="opengrep",
        help="Dataflow engine to invoke (default: opengrep; joern is opt-in)",
    )
    df_parser.add_argument(
        "--entry",
        action="append",
        dest="entries",
        default=None,
        metavar="EP_ID",
        help=(
            "Restrict the run and refresh stored edges only for matching entrypoint ID "
            "(repeatable); other entrypoints keep their previously stored edges"
        ),
    )
    df_parser.add_argument(
        "--max-entries",
        type=_positive_int,
        default=50,
        help=(
            "Maximum number of entrypoints to refresh and retain (default: 50); when a run "
            "is trimmed, entrypoints beyond the cap keep their previously stored edges"
        ),
    )
    df_parser.add_argument(
        "--timeout-sec",
        type=_positive_int,
        default=600,
        help="Timeout in seconds for dataflow engine subprocess (default: 600)",
    )
    df_parser.add_argument(
        "--docs-dir", default=DEFAULT_DOCS_DIR, help="Target docs output directory"
    )
    df_parser.add_argument("--cache-dir", default=None, help="Cache directory override")
    df_parser.add_argument(
        "--no-interfile",
        action="store_true",
        default=False,
        help="Disable Opengrep interfile taint analysis (intrafile only)",
    )
    df_parser.add_argument(
        "--jvm-max-heap-mb",
        type=_positive_int,
        default=None,
        help="JVM max heap in MB for Joern",
    )
    df_parser.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Stdout output format (default: text)",
    )
    df_parser.add_argument(
        "--sarif-out",
        default=None,
        help="Write SARIF 2.1.0 report to path",
    )

    # 11. agent-guide
    guide_parser = subparsers.add_parser(
        "agent-guide",
        help="Print a concise coding-agent cheat sheet for querying the index",
    )
    guide_parser.add_argument(
        "--repo",
        default=None,
        help="Optional target repository path to report indexed commit and file count",
    )
    guide_parser.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 12. mcp
    mcp_parser = subparsers.add_parser(
        "mcp",
        help="Run a local, read-only stdio MCP server over persisted index.db and graph.json",
    )
    mcp_parser.add_argument(
        "--repo",
        default=".",
        help="Target repository path (default: current directory)",
    )
    mcp_parser.add_argument("--cache-dir", default=None, help="Cache directory override")
    mcp_parser.add_argument(
        "--docs-dir",
        default=DEFAULT_DOCS_DIR,
        help="Target docs directory containing graph.json",
    )

    # 13. init
    init_parser = subparsers.add_parser(
        "init",
        help="Configure local MCP and optional agent instruction files for a repository",
    )
    init_parser.add_argument(
        "repo",
        nargs="?",
        default=".",
        help="Target repository path (default: current directory)",
    )
    init_parser.add_argument(
        "--tools",
        default=None,
        help="Comma-separated tools: claude,cursor,vscode,codex (default: auto-detect)",
    )
    init_parser.add_argument(
        "--command",
        dest="mcp_command",
        default="arch-indexer",
        help="MCP server command to invoke (default: arch-indexer)",
    )
    init_parser.add_argument(
        "--docs-dir",
        default=DEFAULT_DOCS_DIR,
        help="Docs directory forwarded to MCP when non-default",
    )
    init_parser.add_argument(
        "--cache-dir",
        default=None,
        help="Cache directory forwarded to MCP when set",
    )
    init_parser.add_argument(
        "--agents-md",
        action="store_true",
        default=False,
        help="Insert or update managed arch-indexer instructions block in AGENTS.md",
    )
    init_parser.add_argument(
        "--claude-md",
        action="store_true",
        default=False,
        help="Insert or update managed arch-indexer instructions block in CLAUDE.md",
    )
    init_parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Print planned changes without writing files",
    )
    init_parser.add_argument(
        "--check",
        action="store_true",
        default=False,
        help="Exit 0 if configured identically, 3 if missing or drifted, without writing files",
    )
    init_parser.add_argument(
        "--index",
        action="store_true",
        default=False,
        help=(
            "Also run `arch-indexer index` after writing configuration "
            "(online by default; pass --offline to skip toolchain downloads)"
        ),
    )
    init_parser.add_argument(
        "--offline",
        action="store_true",
        default=False,
        help="Skip toolchain downloads when used with --index",
    )

    # doctor
    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Check toolchain runtimes, SCIP indexers, and repository dependency readiness",
    )
    doctor_parser.add_argument(
        "repo",
        nargs="?",
        default=".",
        help="Target repository path (default: current directory)",
    )
    doctor_parser.add_argument(
        "--cache-dir",
        default=None,
        help="Custom cache directory path",
    )
    doctor_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )

    # 14. export
    export_parser = subparsers.add_parser(
        "export",
        help="Export deterministic architecture and API artifacts",
    )
    export_sub = _add_config_subparsers(
        export_parser, config_parent, dest="export_action", required=True
    )
    export_openapi = export_sub.add_parser(
        "openapi",
        help="Export deterministic OpenAPI 3.1.0 specification from indexed routes",
    )
    export_openapi.add_argument("repo", help="Target repository path")
    export_openapi.add_argument("--out", default=None, help="Output file path (default: stdout)")
    export_openapi.add_argument(
        "--format",
        choices=["yaml", "json"],
        default="yaml",
        help="Output format (default: yaml)",
    )
    export_openapi.add_argument("--title", default=None, help="OpenAPI info.title override")
    export_openapi.add_argument(
        "--api-version",
        # Exported OpenAPI info.version default for user APIs, deliberately decoupled
        # from arch-indexer's own package version.
        default="0.1.0",
        help="OpenAPI info.version (default: 0.1.0)",
    )
    export_openapi.add_argument(
        "--server",
        action="append",
        default=None,
        help="Server URL to include in OpenAPI servers (repeatable)",
    )
    export_openapi.add_argument(
        "--include-internal",
        action="store_true",
        default=False,
        help="Include internal health and metrics routes",
    )
    export_openapi.add_argument(
        "--include-rpc",
        action="store_true",
        default=False,
        help="Include ConnectRPC and gRPC routes",
    )
    export_openapi.add_argument(
        "--max-depth",
        type=_non_negative_int,
        default=6,
        help="Maximum forward call-graph depth for boundary reachability (default: 6)",
    )
    export_openapi.add_argument(
        "--docs-dir",
        default=DEFAULT_DOCS_DIR,
        help="Docs directory containing graph.json",
    )
    export_openapi.add_argument("--cache-dir", default=None, help="Cache directory override")

    # 15. docs
    docs_parser = subparsers.add_parser("docs", help="One-step documentation generation")
    docs_sub = _add_config_subparsers(docs_parser, config_parent, dest="docs_action", required=True)
    docs_gen = docs_sub.add_parser(
        "generate", help="Index, describe, plan, write, assemble, and gate-repair docs"
    )
    docs_gen.add_argument("repo", help="Target repository path")
    docs_gen.add_argument("--docs-dir", default=DEFAULT_DOCS_DIR, help="Docs output directory")
    docs_gen.add_argument("--cache-dir", default=None, help="Cache directory override")
    docs_gen.add_argument(
        "--provider",
        choices=["openai", "gemini", "anthropic"],
        default=None,
        help="LLM provider override",
    )
    docs_gen.add_argument("--model", default=None, help="LLM model override")
    docs_gen.add_argument("--base-url", default=None, help="LLM endpoint base URL override")
    docs_gen.add_argument(
        "--offline", action="store_true", default=False, help="Run indexing offline"
    )
    docs_gen.add_argument(
        "--max-workers",
        type=_positive_int,
        default=None,
        help="Parallel LLM worker count (default: 4, or 1 for localhost --base-url)",
    )
    docs_gen.add_argument(
        "--max-retries",
        type=_non_negative_int,
        default=2,
        help="Max repair retries per packet (default: 2)",
    )
    docs_gen.add_argument(
        "--timeout-s",
        type=_positive_float,
        default=None,
        help="HTTP request timeout in seconds (default: 120, or 600 for localhost --base-url)",
    )
    docs_gen.add_argument(
        "--context-budget",
        type=_positive_int,
        default=None,
        help="Approximate token budget for each LLM packet prompt",
    )
    docs_gen.add_argument(
        "--resume",
        action="store_true",
        default=False,
        help="Resume from per-packet checkpoint in cache",
    )
    docs_gen.add_argument(
        "--verify-claims",
        action="store_true",
        default=False,
        help="Run cross-family claim verification (plan -> judge -> gate) after assembly",
    )
    docs_gen.add_argument(
        "--judge-provider",
        choices=["openai", "gemini", "anthropic"],
        default=None,
        help="Judge LLM provider for --verify-claims",
    )
    docs_gen.add_argument(
        "--judge-model",
        default=None,
        help="Judge LLM model for --verify-claims",
    )
    docs_gen.add_argument(
        "--judge-base-url",
        default=None,
        help="Judge LLM endpoint base URL for --verify-claims",
    )

    return parser


def _skip_config_flags(tokens: list[str], idx: int) -> int:
    while idx < len(tokens):
        if tokens[idx] == "--config" and idx + 1 < len(tokens):
            idx += 2
        elif tokens[idx].startswith("--config="):
            idx += 1
        else:
            break
    return idx


def _preprocess_query_argv(argv: Sequence[str] | None, query_actions: frozenset[str]) -> list[str]:
    """Insert ``.`` as ``<repo>`` when ``query <action> ...`` omits it.

    A first token that names an existing directory stays the ``<repo>``, so a repository
    literally named like an action still wins over the implicit ``.``.
    """
    tokens = list(sys.argv[1:] if argv is None else argv)
    idx = _skip_config_flags(tokens, 0)
    if idx < len(tokens) and tokens[idx] == "query":
        action_idx = _skip_config_flags(tokens, idx + 1)
        if action_idx < len(tokens):
            first = tokens[action_idx]
            if first in query_actions and not Path(first).is_dir():
                return [*tokens[:action_idx], ".", *tokens[action_idx:]]
    return tokens


def _diag_fallback_detail(diag: dict[str, Any]) -> str:
    kind = str(diag.get("phase") or "scan")
    file_path = str(diag.get("file") or "")
    size_bytes = diag.get("size_bytes")
    if file_path and size_bytes is not None:
        return f"{kind}: {file_path}, {size_bytes} bytes"
    if file_path:
        return f"{kind}: {file_path}"
    return kind


def _read_coverage_diagnostics(graph_path: Path) -> list[dict[str, Any]]:
    data = json.loads(graph_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("graph.json root must be a JSON object")
    raw = data.get("coverage_diagnostics")
    if not isinstance(raw, list):
        return []
    return [d for d in raw if isinstance(d, dict)]


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for arch-indexer."""
    parser = build_parser()
    preprocessed = _preprocess_query_argv(argv, getattr(parser, "query_actions", frozenset()))
    try:
        args = parser.parse_args(preprocessed)
        if (
            args.command == "index"
            and args.tier2_only
            and (args.strict_tier1 or args.strict_tier1_any)
        ):
            parser.error("--tier2-only cannot be used with --strict-tier1 or --strict-tier1-any")
    except SystemExit as e:
        return EXIT_OK if e.code in (0, None) else EXIT_ERROR

    config_arg = getattr(args, "config", None)
    effective_config = (
        config_arg if config_arg is not None else (os.environ.get("ARCH_INDEXER_CONFIG") or None)
    )
    if effective_config is not None:
        cfg_file = Path(effective_config).expanduser()
        if not cfg_file.exists():
            sys.stderr.write(f"Error: config file not found: {effective_config}\n")
            return EXIT_ERROR
        if not cfg_file.is_file():
            sys.stderr.write(f"Error: config path is not a file: {effective_config}\n")
            return EXIT_ERROR

    with config_override(config_arg):
        return _dispatch_command(args, parser)


def _dispatch_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Dispatch parsed CLI arguments to the selected subcommand."""

    # Execute implemented commands
    if args.command == "doctor":
        try:
            report = run_doctor(args.repo, cache_dir=args.cache_dir)
            if args.format == "json":
                print(json.dumps(report, indent=2))
            else:
                print(format_doctor_report(report))
            return EXIT_OK
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as e:
            sys.stderr.write(f"Error running doctor: {e}\n")
            return EXIT_ERROR

    if args.command == "toolchain":
        if args.toolchain_action == "status":
            try:
                report = get_toolchain_status(args.repo, cache_dir=args.cache_dir)
                print(format_status_report(report))
                return EXIT_OK
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as e:
                sys.stderr.write(f"Error checking toolchain status: {e}\n")
                return EXIT_ERROR

        elif args.toolchain_action == "ensure":
            if args.repo is None and not args.with_tools:
                sys.stderr.write(
                    "Error ensuring toolchain: --repo is required unless --with is specified\n"
                )
                return EXIT_ERROR
            try:
                ensure_kwargs: dict[str, object] = {
                    "cache_dir": args.cache_dir,
                    "fetch_runtime": args.fetch_runtime,
                }
                if args.with_tools:
                    ensure_kwargs["with_tools"] = args.with_tools
                result = ensure_toolchain(
                    args.repo,
                    **ensure_kwargs,  # type: ignore[arg-type]
                )
                target_label = args.repo or str(result.get("cache_dir") or "cache")
                print(f"Toolchain ensure completed for {target_label}:")
                print(f"  Active languages: {', '.join(result['active_languages'])}")
                if result["installed"]:
                    print(f"  Installed tools:  {', '.join(result['installed'])}")
                if result["skipped"]:
                    print(f"  Already present:  {', '.join(result['skipped'])}")
                for line in result.get("runtimes", []):
                    print(f"  Runtimes:         {line}")
                for w in result["warnings"]:
                    sys.stderr.write(f"Warning: {w}\n")
                return EXIT_OK
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as e:
                sys.stderr.write(f"Error ensuring toolchain: {e}\n")
                return EXIT_ERROR

        elif args.toolchain_action == "prime":
            try:
                primed = prime_toolchain(
                    args.repo,
                    cache_dir=args.cache_dir,
                    fetch_runtime=args.fetch_runtime,
                    maven_args=args.maven_args,
                    gradle_args=args.gradle_args,
                )
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as e:
                sys.stderr.write(f"Error priming toolchain: {e}\n")
                return EXIT_ERROR
            label = "Gradle" if primed.get("build_tool") == "gradle" else "Maven"
            print(f"{label} prime: {' '.join(primed['argv'])}")
            if primed["returncode"] != 0:
                sys.stderr.write(primed["output"][-2000:])
                sys.stderr.write(f"Error: {label} prime exited {primed['returncode']}\n")
                return EXIT_ERROR
            if label == "Gradle":
                print(
                    "Gradle prime completed; "
                    "index --offline can now run `clean compileJava --offline`."
                )
            else:
                print("Maven prime completed; index --offline can now run `clean compile -o`.")
            return EXIT_OK

    elif args.command == "index":
        try:
            if not args.offline and not args.tier2_only:
                try:
                    ensure_toolchain(
                        args.repo,
                        cache_dir=args.cache_dir,
                        fetch_runtime=getattr(args, "fetch_runtime", False),
                    )
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    sys.stderr.write(f"Warning: Toolchain ensure failed: {exc}\n")
            rc = run_index(
                args.repo,
                offline=args.offline,
                tier2_only=args.tier2_only,
                strict_tier1=args.strict_tier1,
                strict_tier1_any=args.strict_tier1_any,
                force_full=args.force_full,
                node_max_heap_mb=args.node_max_heap_mb,
                jvm_max_heap_mb=args.jvm_max_heap_mb,
                unit_timeout_sec=args.unit_timeout_sec,
                max_parallel_units=args.max_parallel_units,
                chunk_files=args.chunk_files,
                docs_dir=args.docs_dir,
                auto_relocate_citations=args.auto_relocate_citations,
                include_tests=args.include_tests,
                module_depth=args.module_depth,
                viewer=args.viewer,
                cache_dir=args.cache_dir,
                maven_args=args.maven_args,
                maven_online=args.maven_online,
                maven_reactor=args.maven_reactor,
                gradle_args=args.gradle_args,
                gradle_online=args.gradle_online,
            )
            if rc in (EXIT_OK, EXIT_DELTA_DETECTED):
                graph_path = Path(args.repo) / args.docs_dir / "graph.json"
                if graph_path.is_file():
                    try:
                        for d in _read_coverage_diagnostics(graph_path):
                            uid, reason, fw = d.get("unit_id"), d.get("reason"), d.get("framework")
                            detail = fw if fw else _diag_fallback_detail(d)
                            sys.stderr.write(f"Warning: {uid}: {reason} ({detail})\n")
                    except (OSError, ValueError):
                        pass
            return rc
        except (OSError, RuntimeError, ValueError) as e:
            sys.stderr.write(f"Error during indexing: {e}\n")
            return EXIT_ERROR

    elif args.command == "plan":
        try:
            return run_plan(
                repo=args.repo,
                by=args.by,
                max_lines_per_worker=args.max_lines_per_worker,
                max_symbols_per_worker=args.max_symbols_per_worker,
                max_sections_per_worker=args.max_sections_per_worker,
                cache_dir=args.cache_dir,
            )
        except Exception as e:
            sys.stderr.write(f"Error planning worker packets: {e}\n")
            return EXIT_ERROR

    elif args.command == "assemble":
        try:
            return assemble(
                repo=args.repo,
                drafts_dir=args.drafts_dir,
                docs_dir=args.docs_dir,
                diagrams=args.diagrams,
                remove_slices=args.remove_slices,
                cache_dir=args.cache_dir,
                style_gate=args.style_gate,
            )
        except Exception as e:
            sys.stderr.write(f"Error assembling documentation: {e}\n")
            return EXIT_ERROR

    elif args.command == "query":
        if args.query_action == "frameworks":
            from arch_indexer.core.route_rules import (
                generate_full_coverage_matrix,
                render_full_coverage_matrix_markdown,
                render_full_coverage_matrix_text,
            )

            rows = generate_full_coverage_matrix()
            if args.format == "json":
                sys.stdout.write(json.dumps(rows, indent=2) + "\n")
            elif args.format == "markdown":
                sys.stdout.write(render_full_coverage_matrix_markdown(rows))
            else:
                sys.stdout.write(render_full_coverage_matrix_text(rows))
            return EXIT_OK
        if args.query_action == "coverage":
            real_target = Path(os.path.realpath(os.path.expanduser(args.repo)))
            graph_path = Path(args.repo) / args.docs_dir / "graph.json"
            if not graph_path.is_file():
                for ancestor in real_target.parents:
                    cand = ancestor / args.docs_dir / "graph.json"
                    if cand.is_file():
                        sys.stderr.write(
                            f"Note: using index of {ancestor} (queried from {real_target})\n"
                        )
                        graph_path = cand
                        break
            if not graph_path.is_file():
                sys.stderr.write(f"Error: graph.json not found at {graph_path}\n")
                return EXIT_ERROR
            try:
                diags = _read_coverage_diagnostics(graph_path)
            except (OSError, ValueError) as e:
                sys.stderr.write(f"Error reading {graph_path}: {e}\n")
                return EXIT_ERROR
            if args.json:
                sys.stdout.write(json.dumps(diags, indent=2) + "\n")
            else:
                for d in diags:
                    ev = d.get("manifest_evidence")
                    ev_map = ev if isinstance(ev, dict) else {}
                    fw = d.get("framework")
                    if fw or ev_map:
                        col3 = fw
                        col4 = f"{ev_map.get('file', '')}:{ev_map.get('line', '')}"
                    else:
                        col3 = d.get("phase") or "scan"
                        file_path = str(d.get("file") or "")
                        size_bytes = d.get("size_bytes")
                        col4 = (
                            f"{file_path} ({size_bytes} bytes)"
                            if file_path and size_bytes is not None
                            else file_path
                        )
                    sys.stdout.write(f"{d.get('unit_id')}\t{d.get('reason')}\t{col3}\t{col4}\n")
            return EXIT_OK
        if args.query_action == "inventory":
            from arch_indexer.graph import load_graph
            from arch_indexer.inventory import (
                build_inventory,
                format_inventory_csv,
                format_inventory_json,
                format_inventory_text,
            )
            from arch_indexer.query import _resolve_repo_index

            try:
                resolved_root, db_path = _resolve_repo_index(args.repo, args.cache_dir)
                store = IndexStore(db_path, read_only=True)
            except (QueryError, OSError, sqlite3.DatabaseError) as e:
                sys.stderr.write(f"Error: {e}\n")
                return EXIT_ERROR
            try:
                graph_path = resolved_root / args.docs_dir / "graph.json"
                graph_data = load_graph(graph_path) if graph_path.is_file() else {}
                payload = build_inventory(
                    store.conn,
                    graph_data,
                    kind=args.kind,
                    unauthenticated_only=args.unauthenticated_only,
                    mutating_only=args.mutating_only,
                    datastore=args.datastore,
                    max_depth=args.max_depth,
                    limit=args.limit,
                    include_tests=args.include_tests,
                )
            except (OSError, ValueError, sqlite3.DatabaseError) as e:
                sys.stderr.write(f"Error: {e}\n")
                return EXIT_ERROR
            finally:
                store.close()
            if args.format == "json":
                sys.stdout.write(format_inventory_json(payload))
            elif args.format == "csv":
                sys.stdout.write(format_inventory_csv(payload))
            else:
                sys.stdout.write(format_inventory_text(payload))
            return EXIT_OK
        try:
            return run_query(
                args.repo,
                args.query_action,
                symbol=getattr(args, "symbol", None),
                rel_path=getattr(args, "rel_path", None),
                module=getattr(args, "module", None),
                entrypoint_id=getattr(args, "entrypoint_id", None),
                limit=getattr(args, "limit", DEFAULT_QUERY_LIMIT),
                depth=getattr(args, "depth", DEFAULT_FLOW_DEPTH),
                max_depth=getattr(args, "max_depth", DEFAULT_REACH_MAX_DEPTH),
                max_chains=getattr(args, "max_chains", DEFAULT_REACH_MAX_CHAINS),
                kind=getattr(args, "kind", None),
                kinds=getattr(args, "kinds", None),
                grep=getattr(args, "grep", None),
                section=getattr(args, "section", None),
                as_json=args.json,
                include_tests=getattr(args, "include_tests", False),
                include_members=not getattr(args, "no_members", False),
                via_dispatch=getattr(args, "via_dispatch", False),
                cache_dir=args.cache_dir,
                max_tokens=getattr(args, "max_tokens", 2000),
                focus=getattr(args, "focus", None),
                docs_dir=getattr(args, "docs_dir", DEFAULT_DOCS_DIR),
                query_text=getattr(args, "query", None),
            )
        except QueryError as e:
            sys.stderr.write(f"Error: {e}\n")
            return EXIT_ERROR

    elif args.command == "check-citations":
        try:
            return run_check_citations(
                repo=args.repo,
                docs_dir=args.docs_dir,
                output_format=args.format,
                cache_dir=args.cache_dir,
                files=args.files,
                require_complete=True,
            )
        except Exception as e:
            sys.stderr.write(f"Error checking citations: {e}\n")
            return EXIT_ERROR

    elif args.command == "check-mermaid":
        try:
            return run_check_mermaid(
                repo=args.repo,
                docs_dir=args.docs_dir,
                output_format=args.format,
                cache_dir=args.cache_dir,
            )
        except Exception as e:
            sys.stderr.write(f"Error checking mermaid diagrams: {e}\n")
            return EXIT_ERROR

    elif args.command == "check-arch":
        try:
            return run_check_arch(
                repo=args.repo,
                docs_dir=args.docs_dir,
                output_format=args.format,
                forbid=args.forbid,
                cache_dir=args.cache_dir,
                fail_on=args.fail_on,
                advisory=args.advisory,
                ai_audit=args.ai_audit,
            )
        except Exception as e:
            sys.stderr.write(f"Error checking architecture: {e}\n")
            return EXIT_ERROR

    elif args.command == "check-style":
        try:
            return run_check_style(
                args.repo,
                args.docs_dir,
                args.format,
                args.files,
                args.include_descriptions,
                args.max_pct,
                args.min_units,
                args.advisory,
                args.cache_dir,
            )
        except Exception as e:
            sys.stderr.write(f"Error checking style: {e}\n")
            return EXIT_ERROR

    elif args.command == "pr-check":
        return _handle_pr_check(args)

    elif args.command == "trace":
        if args.trace_action == "ingest":
            try:
                repo_path = Path(args.repo)
                docs_path = Path(args.docs_dir)
                if not docs_path.is_absolute():
                    docs_path = repo_path / docs_path

                if args.jaeger:
                    if not args.service:
                        sys.stderr.write("Error: --jaeger requires --service NAME\n")
                        return EXIT_ERROR
                    jaeger_res = fetch_traces(
                        args.jaeger,
                        args.service,
                        lookback_s=args.lookback,
                        limit=args.limit,
                    )
                    spans = list(jaeger_res)
                    source_info = jaeger_res.source
                elif args.collector_file:
                    cpath = Path(args.collector_file)
                    spans = load_otlp_json(cpath)
                    source_info = {
                        "kind": "otlp-json",
                        "uri_redacted": cpath.name,
                        "service_names": sorted(
                            {s["service_name"] for s in spans if s["service_name"]}
                        ),
                    }
                elif args.from_runtime_db:
                    with RuntimeSpanStore(
                        repo_path, cache_dir=args.cache_dir, read_only=True
                    ) as rstore:
                        spans = rstore.load_spans(service=args.service)
                        db_name = rstore.db_path.name
                    source_info = {
                        "kind": "runtime-db",
                        "uri_redacted": db_name,
                        "service_names": sorted(
                            {str(s["service_name"]) for s in spans if s.get("service_name")}
                        ),
                    }
                else:
                    opath = Path(args.otlp_file)
                    spans, skind = _load_otlp_auto(opath)
                    source_info = {
                        "kind": skind,
                        "uri_redacted": opath.name,
                        "service_names": sorted(
                            {s["service_name"] for s in spans if s["service_name"]}
                        ),
                    }

                overview, chunks = load_bundle_for_join(docs_path)
                cache_paths = RepoCachePaths.from_repo(repo_path, cache_dir_override=args.cache_dir)
                if cache_paths.index_db.is_file():
                    with IndexStore(cache_paths.index_db, read_only=True) as store:
                        overlay = join(
                            spans,
                            overview,
                            chunks,
                            store=store,
                            path_map=args.path_prefix_map,
                            source=source_info,
                        )
                else:
                    overlay = join(
                        spans,
                        overview,
                        chunks,
                        store=None,
                        path_map=args.path_prefix_map,
                        source=source_info,
                    )

                total_spans = len(spans)
                join_stats = overlay.get("join_stats") or {}
                exact_matched_cnt = int(
                    join_stats.get(
                        "exact_matched_spans",
                        total_spans - overlay["unmatched"]["span_count"],
                    )
                )
                service_cnt = int(join_stats.get("service_matched_spans", 0))
                if total_spans == 0 or (exact_matched_cnt / total_spans) < 0.10:
                    sys.stderr.write(
                        "Runtime overlay exact match rate too low "
                        f"({exact_matched_cnt}/{total_spans} exact spans matched; "
                        f"{service_cnt} service-tier excluded).\n"
                    )
                    top_unmatched = overlay["unmatched"]["top_names"]
                    if top_unmatched:
                        sys.stderr.write("Top unmatched span names:\n")
                        for name, cnt in top_unmatched:
                            sys.stderr.write(f"  {cnt:4d}  {name}\n")
                    return EXIT_VALIDATION_FAILED

                json_path, js_path = write_runtime_overlay(docs_path / "arch", overlay)
                print(
                    f"Wrote runtime overlay ({exact_matched_cnt}/{total_spans} "
                    f"exact spans matched): {json_path}, {js_path}"
                )
                return EXIT_OK
            except (OSError, RuntimeError, ValueError, sqlite3.Error) as e:
                sys.stderr.write(f"Error ingesting traces: {e}\n")
                return EXIT_ERROR

    elif args.command == "debug":
        if args.debug_action == "listen":
            try:
                return listen_otlp(
                    args.repo,
                    host=args.host,
                    port=args.port,
                    cache_dir=args.cache_dir,
                    ndjson_path=args.ndjson,
                    once=args.once,
                    max_spans=args.max_spans,
                )
            except (OSError, RuntimeError, ValueError, sqlite3.Error) as e:
                sys.stderr.write(f"Error in debug listen: {e}\n")
                return EXIT_ERROR

    elif args.command == "serve":
        try:
            if args.jaeger and args.from_runtime_db:
                sys.stderr.write("Error: --jaeger and --from-runtime-db are mutually exclusive\n")
                return EXIT_ERROR
            if args.jaeger and not args.service:
                sys.stderr.write("Error: --jaeger requires --service NAME\n")
                return EXIT_ERROR
            return serve_viewer(
                args.repo,
                docs_dir=args.docs_dir,
                host=args.host,
                port=args.port,
                jaeger_url=args.jaeger,
                service=args.service,
                lookback_s=args.lookback,
                limit=args.limit,
                path_map=args.path_prefix_map,
                cache_dir=args.cache_dir,
                poll_interval_s=args.poll_interval,
                from_runtime_db=True if args.from_runtime_db else (False if args.jaeger else None),
            )
        except (OSError, RuntimeError, ValueError) as e:
            sys.stderr.write(f"Error serving viewer: {e}\n")
            return EXIT_ERROR

    elif args.command == "dataflow":
        try:
            res = run_dataflow(
                args.repo,
                engine=args.engine,
                entries=args.entries,
                max_entries=args.max_entries,
                timeout_sec=args.timeout_sec,
                docs_dir=args.docs_dir,
                cache_dir=args.cache_dir,
                interfile=not args.no_interfile,
                jvm_max_heap_mb=args.jvm_max_heap_mb,
            )
            sarif_text = (
                format_dataflow_sarif(res.get("rows", ()))
                if (args.sarif_out or args.format == "sarif")
                else None
            )
            if args.sarif_out and sarif_text is not None:
                out_p = Path(args.sarif_out)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(sarif_text, encoding="utf-8")
            if args.format == "sarif":
                sys.stdout.write(sarif_text or "")
            elif args.format == "json":
                summary = {
                    "tool": res["tool"],
                    "tool_version": res["tool_version"],
                    "edge_count": res["edge_count"],
                    "json_path": str(res["json_path"]),
                    "js_path": str(res["js_path"]),
                }
                print(json.dumps(summary, indent=2, sort_keys=True))
            else:
                print(
                    f"Dataflow ({res['tool']} {res['tool_version']}): "
                    f"{res['edge_count']} edge(s) written to {res['json_path']}"
                )
            return EXIT_OK
        except DataflowToolMissingError as e:
            sys.stderr.write(f"Missing dataflow engine: {e}\n")
            return EXIT_TOOLCHAIN_MISSING
        except (
            OSError,
            RuntimeError,
            ValueError,
            subprocess.SubprocessError,
        ) as e:
            sys.stderr.write(f"Error running dataflow: {e}\n")
            return EXIT_ERROR

    elif args.command == "describe":
        if args.describe_action == "plan":
            try:
                return run_describe_plan(
                    args.repo,
                    top_flows=args.top_flows,
                    docs_dir=args.docs_dir,
                    cache_dir=args.cache_dir,
                    out_path=args.out,
                )
            except Exception as e:
                sys.stderr.write(f"Error planning descriptions: {e}\n")
                return EXIT_ERROR
        elif args.describe_action == "check":
            try:
                return run_describe_check(
                    args.repo,
                    input_path=args.input,
                    docs_dir=args.docs_dir,
                    output_format=args.format,
                    cache_dir=args.cache_dir,
                )
            except Exception as e:
                sys.stderr.write(f"Error checking descriptions: {e}\n")
                return EXIT_ERROR

    elif args.command == "verify-claims":
        if args.claims_action == "plan":
            try:
                return run_verify_claims_plan(
                    args.repo,
                    docs_dir=args.docs_dir,
                    descriptions_path=args.descriptions,
                    cache_dir=args.cache_dir,
                    out_path=args.out,
                )
            except Exception as e:
                sys.stderr.write(f"Error planning claim verification: {e}\n")
                return EXIT_ERROR
        elif args.claims_action == "gate":
            try:
                return run_verify_claims_gate(
                    args.repo,
                    verdicts=args.verdicts,
                    writer_model=args.writer_model,
                    judge_model=args.judge_model,
                    writer_family=args.writer_family,
                    judge_family=args.judge_family,
                    judges=args.judges,
                    max_partial=args.max_partial,
                    plan_path=args.plan,
                    descriptions_path=args.descriptions,
                    docs_dir=args.docs_dir,
                    cache_dir=args.cache_dir,
                    output_format=args.format,
                )
            except Exception as e:
                sys.stderr.write(f"Error gating claims: {e}\n")
                return EXIT_ERROR
        elif args.claims_action == "calibrate":
            try:
                return run_verify_claims_calibrate(
                    args.ground_truth,
                    args.verdicts,
                    doc_count=args.doc_count,
                    min_precision=args.min_precision,
                    min_recall=args.min_recall,
                    output_format=args.format,
                )
            except Exception as e:
                sys.stderr.write(f"Error calibrating judge: {e}\n")
                return EXIT_ERROR

    elif args.command == "agent-guide":
        try:
            sys.stdout.write(
                render_agent_guide(
                    repo=args.repo,
                    cache_dir=args.cache_dir,
                    parser=parser,
                )
            )
            return EXIT_OK
        except Exception as e:
            sys.stderr.write(f"Error generating agent guide: {e}\n")
            return EXIT_ERROR

    elif args.command == "mcp":
        try:
            return serve_stdio(
                Path(args.repo),
                cache_dir=Path(args.cache_dir) if args.cache_dir else None,
                docs_dir=args.docs_dir,
            )
        except Exception as e:
            sys.stderr.write(f"Error running MCP stdio server: {e}\n")
            return EXIT_ERROR

    elif args.command == "init":
        try:
            result = run_init(
                args.repo,
                tools=args.tools,
                command=args.mcp_command,
                docs_dir=args.docs_dir,
                cache_dir=args.cache_dir,
                agents_md=args.agents_md,
                claude_md=args.claude_md,
                dry_run=args.dry_run,
                check=args.check,
            )
        except Exception as e:
            sys.stderr.write(f"Error initializing MCP configuration: {e}\n")
            return EXIT_ERROR

        sys.stdout.write(format_init_summary(result, dry_run=args.dry_run, check=args.check))
        if args.check:
            return EXIT_VALIDATION_FAILED if result.has_drift else EXIT_OK
        if args.index and not args.dry_run:
            if not args.offline:
                try:
                    ensure_toolchain(args.repo, cache_dir=args.cache_dir)
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    sys.stderr.write(f"Warning: Toolchain ensure failed: {exc}\n")
            try:
                rc = run_index(
                    args.repo,
                    offline=args.offline,
                    docs_dir=args.docs_dir,
                    cache_dir=args.cache_dir,
                )
            except (OSError, RuntimeError, ValueError) as e:
                sys.stderr.write(f"Error during indexing: {e}\n")
                return EXIT_ERROR
            return EXIT_OK if rc in (EXIT_OK, EXIT_DELTA_DETECTED) else rc
        return EXIT_OK

    elif args.command == "docs" and args.docs_action == "generate":
        try:
            return run_docs_generate(
                args.repo,
                docs_dir=args.docs_dir,
                cache_dir=args.cache_dir,
                provider=args.provider,
                model=args.model,
                base_url=args.base_url,
                offline=args.offline,
                max_workers=args.max_workers,
                max_retries=args.max_retries,
                timeout_s=args.timeout_s,
                context_budget=args.context_budget,
                resume=args.resume,
                verify_claims=args.verify_claims,
                judge_provider=args.judge_provider,
                judge_model=args.judge_model,
                judge_base_url=args.judge_base_url,
            )
        except Exception as e:
            sys.stderr.write(f"Error generating documentation: {e}\n")
            return EXIT_ERROR

    elif args.command == "export" and args.export_action == "openapi":
        from arch_indexer.export_openapi import build_openapi_spec, format_openapi
        from arch_indexer.graph import load_graph
        from arch_indexer.query import _resolve_repo_index

        try:
            resolved_root, db_path = _resolve_repo_index(args.repo, args.cache_dir)
            store = IndexStore(db_path, read_only=True)
        except (QueryError, OSError, sqlite3.DatabaseError) as e:
            sys.stderr.write(f"Error: {e}\n")
            return EXIT_ERROR
        try:
            graph_path = resolved_root / args.docs_dir / "graph.json"
            graph_data = load_graph(graph_path) if graph_path.is_file() else {}
            spec = build_openapi_spec(
                store.conn,
                graph_data,
                repo_root=resolved_root,
                title=args.title,
                api_version=args.api_version,
                servers=args.server,
                include_internal=args.include_internal,
                include_rpc=args.include_rpc,
                max_depth=args.max_depth,
            )
            rendered = format_openapi(spec, args.format)
            if args.out:
                out_path = Path(args.out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(rendered, encoding="utf-8")
            else:
                sys.stdout.write(rendered)
        except (OSError, ValueError, sqlite3.DatabaseError) as e:
            sys.stderr.write(f"Error: {e}\n")
            return EXIT_ERROR
        finally:
            store.close()
        return EXIT_OK

    # All other commands are out of scope for this task and exit 1
    sys.stderr.write(f"Command '{args.command}' is not implemented yet\n")
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
