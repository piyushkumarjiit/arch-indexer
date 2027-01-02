# arch-indexer

`arch-indexer` is a **deterministic, local-first Architecture Truth Engine** for coding agents, zero-LLM pull-request checks, and AppSec/API discovery. Every index query, architectural diff, OpenAPI export, and SARIF report runs locally with zero LLM calls and traces claims to `file:line` evidence.

## How it works

1. **Index (no AI, fast and local).** Detects languages, runs `arch-indexer toolchain ensure` automatically (unless `--offline` is passed) to install pinned indexers, and builds `<cache>/repos/<id>/index.db` plus `docs/graph.json`. Uses Tier 1 SCIP when resolvable (Python, TypeScript, Java Maven/Gradle, Go, and C# or Rust when a host-installed `scip-dotnet` or `rust-analyzer` is found) with a no-build Tier 2 `tree-sitter` fallback, alongside declarative route packs (`src/arch_indexer/rules/routes.toml`), OpenAPI 3.x / Swagger 2.x specs, Protobuf `google.api.http` + ConnectRPC/gRPC definitions, and infra manifests (Dockerfiles, Compose/Kubernetes, Terraform, SQL).
2. **Coding-Agent Truth & MCP (no AI, fast local queries).** Run `arch-indexer init` to configure local stdio MCP (`arch-indexer mcp`, exposing 15 read-only tools over `index.db` and `docs/graph.json`), `query arch-map` for a token-budgeted architecture map, and `query def|refs|reach|flow-trace` for exact symbol and call-chain lookups.
3. **Zero-LLM PR Gate & CI.** `arch-indexer pr-check` computes base-vs-head architectural diffs, blast radius, and sticky Markdown PR comments (plus JSON and SARIF 2.1.0), while `check-arch` enforces forbidden dependencies and module cycle rules.
4. **AppSec & API Discovery.** `query inventory` lists discovered entrypoints, auth guards, and reachable data-store/external sinks; `export openapi` emits deterministic OpenAPI 3.1.0 YAML/JSON; `check-arch`, `pr-check`, and opt-in `dataflow` (Opengrep/Joern) emit SARIF 2.1.0.
5. **Interactive Viewer & Verifiable Docs Layer.** `index` writes `docs/arch/` bundles and an offline `docs/flow-viewer.html` (with optional `trace ingest` runtime overlays). When driven by an external orchestrator (or via opt-in `docs generate`), `plan`, `assemble`, `describe`, `verify-claims`, `check-citations`, `check-mermaid`, and `check-style` produce citation-verified `DESIGN.md` and `USER_GUIDE.md`.

Querying, graphing, PR checks, assembly, and validation run offline; `toolchain prime` prepares Java Maven/Gradle caches online, and `index --maven-online` / `--gradle-online` allow build-tool fetches during indexing.

## Install and usage

```bash
pip install -e .   # add "[dev]" for pytest, pytest-xdist, hypothesis and ruff; add "[browser]" for the Playwright Chromium test

# Toolchain management & diagnostics
arch-indexer doctor [<repo>] [--cache-dir <dir>] [--format text|json]
arch-indexer toolchain status --repo /path/to/repo
arch-indexer toolchain ensure --repo /path/to/repo   # install missing pinned indexers (also run automatically by index without --offline)
arch-indexer toolchain ensure --with opengrep        # install an optional deep dataflow engine (repeatable; --repo optional)
arch-indexer toolchain prime --repo /path/to/repo    # online: install Maven/Gradle dependencies so index --offline can build Java

# Index a repository (Tier 1 SCIP, Tier 2 tree-sitter fallback; tests are indexed for references
# but excluded from modules, packets, entrypoints and diagrams unless --include-tests is passed,
# and committed test fixture trees are not indexed at all unless it is passed)
arch-indexer index /path/to/repo [--offline] [--tier2-only] [--include-tests] [--strict-tier1-any] [--max-parallel-units N] [--viewer v2|v1] [--maven-arg=<arg>]... [--maven-online] [--maven-reactor | --no-maven-reactor] [--gradle-arg=<arg>]... [--gradle-online]

# Read-only queries over the local index (offline, deterministic; <repo> is optional from inside
# an indexed repository or subdirectory)
arch-indexer query [<repo>] def <symbol> [--json]
arch-indexer query [<repo>] refs <symbol> [--limit 100] [--kind <k>[,<k>...]] [--no-members] [--via-dispatch] [--include-tests] [--json]
arch-indexer query [<repo>] file-symbols <rel-path> [--json]
arch-indexer query [<repo>] units [--json]
arch-indexer query [<repo>] entrypoints [--module <mod>] [--limit 100] [--kind <k>[,<k>...]] [--grep <substr>] [--include-tests] [--json]
arch-indexer query [<repo>] module-summary <mod> [--section files|symbols|entrypoints|all] [--limit 100] [--include-tests] [--json]
arch-indexer query [<repo>] flow-trace <entrypoint-id> [--depth 6] [--include-tests] [--json]
arch-indexer query [<repo>] reach <symbol> [--max-depth 12] [--max-chains 20] [--kinds <k>[,<k>...]] [--include-tests] [--json]
arch-indexer query [<repo>] coverage [--docs-dir docs] [--json]
arch-indexer query [<repo>] frameworks [--format text|json|markdown]
arch-indexer query [<repo>] arch-map [--max-tokens 2000] [--focus <prefix>] [--include-tests] [--docs-dir docs] [--json]
arch-indexer query [<repo>] inventory [--kind <k>[,<k>...]] [--unauthenticated-only] [--mutating-only] [--datastore <id>] [--max-depth 6] [--format text|json|csv] [--limit 100] [--include-tests]
arch-indexer query [<repo>] search <query> [--limit 20] [--kind <k>[,<k>...]] [--include-tests] [--json]

# Deterministic OpenAPI 3.1.0 specification export from indexed routes, auth guards, and boundaries
arch-indexer export openapi <repo> [--out <path>] [--format yaml|json] [--title <str>] \
  [--api-version <str>] [--server <url>]... [--include-internal] [--include-rpc] [--max-depth 6] [--docs-dir docs] [--cache-dir <dir>]

# Deterministic coding-agent cheat sheet (same body as skills/arch-indexer-coding/SKILL.md)
arch-indexer agent-guide [--repo <path>] [--cache-dir <dir>]

# Optional local, read-only stdio MCP server over index.db and graph.json (no network listener)
arch-indexer mcp [--repo <path>] [--docs-dir docs] [--cache-dir <dir>]

# Auto-configure local MCP (Claude Code, Cursor, VS Code, Codex) and optional AGENTS.md/CLAUDE.md.
# With --index, toolchain ensure downloads missing SCIP indexers by default; pass --offline to skip downloads.
arch-indexer init [<repo>] [--tools claude,cursor,vscode,codex] [--command arch-indexer] \
  [--agents-md] [--claude-md] [--dry-run] [--check] [--index] [--offline]

# Opt-in deep dataflow over indexed entrypoints (offline; install an engine with toolchain ensure --with)
arch-indexer dataflow /path/to/repo [--engine opengrep|joern] [--entry <id>]... [--max-entries 50] \
  [--timeout-sec 600] [--no-interfile] [--jvm-max-heap-mb N] [--format text|json|sarif] \
  [--sarif-out <path>] [--docs-dir docs] [--cache-dir <dir>]

# Join live-production traces onto the v2 bundle (span files offline; Jaeger read-only;
# writes docs/arch/runtime-overlay.v1.{json,js})
arch-indexer trace ingest /path/to/repo (--otlp-file <path> | --collector-file <path> | --jaeger <url> --service <name> | --from-runtime-db [--service <name>]) \
  [--lookback 1h] [--limit 200] [--path-prefix-map SRC=DST]... [--docs-dir docs] [--cache-dir <dir>]

# Optional read-only localhost viewer server, with optional Jaeger or local runtime.db polling
arch-indexer serve /path/to/repo [--docs-dir docs] [--host 127.0.0.1] [--port 8765] \
  [--jaeger <url> --service <name> | --from-runtime-db [--service <name>]] [--lookback 1h] \
  [--limit 200] [--poll-interval <seconds>] [--path-prefix-map SRC=DST]... [--cache-dir <dir>]

# Passive local OTLP/HTTP collector for dev runtime telemetry (secret-masked spans go to the
# cache runtime.db and feed the runtime_spans/runtime_summary MCP tools)
arch-indexer debug listen /path/to/repo [--host 127.0.0.1] [--port 4318] [--ndjson <path> [--once]] [--max-spans 50000] [--cache-dir <dir>]

# Validation gates (offline; exits 0 on clean, 3 on validation failure)
arch-indexer check-citations /path/to/repo [--docs-dir docs] [--file <path>] [--format text|json]
arch-indexer check-mermaid /path/to/repo [--docs-dir docs] [--cache-dir <dir>] [--format text|json]
arch-indexer check-arch /path/to/repo [--docs-dir docs] [--forbid "<src> -> <dst>"]... [--cache-dir <dir>] [--format text|json|sarif] \
  [--fail-on all|rules|sccs|none] [--advisory] [--ai-audit]
arch-indexer check-style /path/to/repo [--docs-dir docs] [--file <path>]... [--include-descriptions] \
  [--max-pct RULE=VAL]... [--min-units <n>] [--advisory] [--cache-dir <dir>] [--format text|json]
arch-indexer pr-check /path/to/repo --base <ref> [--head HEAD] [--docs-dir docs] [--forbid "<src> -> <dst>"]... \
  [--format markdown|json|both|sarif] [--json-out <path>] [--md-out <path>] [--sarif-out <path>] \
  [--prev-comment <path>] [--fail-on none|high|medium|all] [--advisory] [--offline] [--max-depth 4] [--include-tests]

# Bounded worker planning (offline; --by defaults to parts when the bundle holds 2+ parts)
arch-indexer plan /path/to/repo [--by parts|modules] [--max-lines-per-worker 15000] \
  [--max-symbols-per-worker 800] [--max-sections-per-worker 3]

# Deterministic assembly of worker drafts (offline; exits 3 and keeps the drafts on failure)
arch-indexer assemble /path/to/repo --drafts-dir docs/.drafts [--docs-dir docs] \
  [--diagrams <json>] [--remove-slice <packet_id>]... [--style-gate off|advisory|error]

# Plain-language descriptions (offline; check exits 3 on invalid content and writes descriptions.js)
arch-indexer describe plan /path/to/repo [--top-flows 10] [--docs-dir docs]
arch-indexer describe check /path/to/repo [--input docs/arch/descriptions.json] [--format text|json]

# Cross-model claim verification (offline; gate and calibrate exit 3 on a failed check and 1 on invalid input)
arch-indexer verify-claims plan /path/to/repo [--docs-dir docs] [--descriptions <path>]
arch-indexer verify-claims gate /path/to/repo --verdicts <jsonl> [--verdicts <jsonl>]... \
  --writer-model <id> [--judge-model <id>] [--writer-family <family>] [--judge-family <family>] \
  [--judges 1] [--max-partial 0.05] [--format text|json]
arch-indexer verify-claims calibrate --ground-truth <json> --verdicts <jsonl> \
  [--doc-count <n>] [--min-precision 0.90] [--min-recall 0.90] [--format text|json]

# Opt-in one-step LLM documentation generation (calls the configured LLM provider)
arch-indexer docs generate /path/to/repo [--provider openai|gemini|anthropic] [--model <id>] \
  [--base-url <url>] [--offline] [--max-workers 4] [--max-retries 2] [--timeout-s <s>] \
  [--context-budget <tokens>] [--resume] [--verify-claims [--judge-provider openai|gemini|anthropic] \
  [--judge-model <id>] [--judge-base-url <url>]]
```

### MCP Server Setup

`arch-indexer mcp` runs a local, read-only newline-delimited JSON-RPC 2.0 stdio MCP server over `index.db` and `docs/graph.json` (no network listener). It exposes `def`, `refs`, `reach`, `blast_radius`, `flow_trace`, `architecture_violations`, `dead_routes`, `entrypoints`, `file_symbols`, `module_summary`, `units`, `coverage`, `arch_map`, `api_inventory`, and `search_code`, plus `runtime_spans` and `runtime_summary` once `debug listen` has recorded runtime spans for the repository.

Run `arch-indexer init [<repo>]` to merge-configure MCP for detected tools (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.codex/config.toml`; fallback `claude`) without overwriting sibling servers. Pass `--agents-md` / `--claude-md` to insert a managed `<!-- arch-indexer:start/end -->` quick-reference block, `--dry-run` to preview, `--check` to exit `3` on drift, or `--index` to download missing SCIP indexers and run `index` (pass `--offline` to skip downloads and run `index --offline`).

- **Claude Code** (`claude mcp add` or `.mcp.json` at repo root):

```json
{
  "mcpServers": {
    "arch-indexer": {
      "command": "arch-indexer",
      "args": ["mcp", "--repo", "/path/to/repo"]
    }
  }
}
```

- **Cursor** (`.cursor/mcp.json` in the workspace or `~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "arch-indexer": {
      "command": "arch-indexer",
      "args": ["mcp", "--repo", "${workspaceFolder}"]
    }
  }
}
```

- **Generic stdio MCP client** (pass `--docs-dir` / `--cache-dir` if non-default):

```bash
arch-indexer mcp --repo /path/to/repo --docs-dir docs
```

### AppSec & API Discovery

`arch-indexer` discovers HTTP, RPC, event, scheduled-job, and frontend API surfaces across Tier 1/2 language plugins, declarative route packs (`src/arch_indexer/rules/routes.toml`), OpenAPI 3.x / Swagger 2.x specs, and Protobuf `google.api.http` + ConnectRPC/gRPC definitions:

- **`query inventory`**: Lists discovered entrypoints with auth guards and reachable data-store/external-sink boundaries (`--unauthenticated-only`, `--mutating-only`, `--datastore ds:...`, `--format text|json|csv`).
- **`export openapi`**: Emits a deterministic OpenAPI 3.1.0 YAML or JSON specification from indexed routes, auth guards, and boundaries (`--include-internal`, `--include-rpc`, `--server <url>`, `--out <path>`).
- **SARIF 2.1.0**: `check-arch --format sarif`, `pr-check --format sarif` / `--sarif-out`, and `dataflow --format sarif` / `--sarif-out` emit SARIF 2.1.0 for code-scanning and CI pipelines.

### Validation Gates

- **`check-citations`**: Parses footnote references (``[^n]: `file_path:line` — `symbol` ``) in `docs/DESIGN.md` and `docs/USER_GUIDE.md` (or specific files passed with `--file`). Verifies that each cited file exists within the repository, line numbers are in range, and symbols match definitions in `index.db` or literal line tokens. Detects dangling footnote references, duplicate definitions, format errors, drifted symbols (`SYMBOL_DRIFTED_TO:<line>`), and, in `docs/DESIGN.md`, technical sections that carry body text but no citations (`UNCITED_SECTION`). In both documents a required `SECTION` block — one without the `:exempt` flag — whose content is only headings, comments, fenced code or footnote definitions fails with `EMPTY_SECTION`.
- **`check-mermaid`**: Pure-Python static validator for fenced ```` ```mermaid ```` diagram blocks in documentation. Verifies diagram declaration headers (`flowchart`, `graph`, `sequenceDiagram`, `classDiagram`, `erDiagram`, `stateDiagram-v2`), non-empty bodies, balanced `subgraph`/`end` blocks and delimiters, balanced `sequenceDiagram` blocks (`loop`, `alt`/`else`, `opt`, `par`/`and`, `rect`, `critical`/`option`, `break`, `box` each closed by `end`), node ID characters, edge arrows, and `AUTO-DIAGRAM` markers. When `docs/graph.json` exists, each `AUTO-DIAGRAM` block must exactly equal the diagram regenerated from that graph, and every deterministic diagram the graph produces must have a block in `docs/DESIGN.md`; edits or missing blocks fail with exit `3`. `--cache-dir` is accepted and validated, and fails with exit `1` when the path exists but is not a directory.
- **`check-arch`**: Deterministic architecture linter over `docs/graph.json` (plus `docs/arch/overview.json` when present) and `.arch-indexer.toml`. Reports module dependency cycles (each strongly connected component summarised once, ignoring callback `registers` edges), non-infra modules unreachable from any entrypoint or frontend caller (following call edges, module-level imports and Vite `index.html` entry roots and files named by `package.json` scripts, and ignoring tool config, data-only, `__init__`-only, Alembic migration and Entity Framework migration modules), inbound entrypoints with no incoming or outgoing edges, and violations of `[arch.rules] forbid` / `--forbid` rules (for example `"part:ui -> ds:postgres"`). Exits `0` when clean, `3` on any violation (narrow this with `--fail-on rules|sccs`, or report without failing via `--fail-on none` / `--advisory`), and `1` when `docs/graph.json` is missing, config/rules are malformed or `--cache-dir` is not a directory; supports `--format text`, `--format json`, and `--format sarif` (SARIF 2.1.0) for CI fitness functions and code scanning. `--ai-audit` adds advisory AI-code audit diagnostics (frontend routes with no backend handler, backend handlers nothing calls, unprotected mutating routes, and potential secrets) and drops forbidden-dependency violations backed only by noise edges (see [section 8.6 of the spec](docs/SPEC.md)):

  ```bash
  # Advisory JSON adds an ai_audit object; its fields are listed in section 8.6 of docs/SPEC.md
  # Advisory JSON includes ai_audit.{dead_fe_routes,unresolved_fe_routes,unwired_handlers,unprotected_mutating_routes,potential_secrets,coverage_diagnostics,limitations,summary} (with summary.filtered_noise_violations)
  ```
- **`check-style`**: Deterministic clear-writing linter (inspired by simplified technical writing practice) for `docs/DESIGN.md` and `docs/USER_GUIDE.md` (or `--file` paths, plus `docs/arch/descriptions.json` with `--include-descriptions`). Enforces sentence- and paragraph-length limits (`STYLE-01`..`STYLE-03`, `STYLE-01-outlier`, `STYLE-02-outlier`), procedural step rules (`STYLE-04`, `STYLE-06`), voice/tense/filler/modal/nominalization checks (`STYLE-05`, `STYLE-07`..`STYLE-10`), controlled-vocabulary and spelling rules from `rules/vocabulary.toml` (`STYLE-11`, `STYLE-14`), semicolon and contraction checks (`STYLE-15`, `STYLE-16`), undefined-acronym reporting (`STYLE-12`), and phantom-identifier verification against `index.db` (`FACT-01`, skipped when `index.db` is absent), with inline `<!-- style-ignore-* -->` suppressions, per-rule percentage thresholds (`--max-pct`, `--min-units`), and `[style]` settings in `.arch-indexer.toml`. Exits `0` when within thresholds (or with `--advisory`), `3` when any rule exceeds `max_pct`, and `1` on invalid arguments or malformed config (see [section 8.7 of the spec](docs/SPEC.md)).
- **`pr-check`**: Base-vs-head architectural diff, blast-radius analysis, and sticky Markdown PR comment renderer (`--base <ref>`, `--head HEAD`). Computes new and newly surfaced architectural findings and impacted entrypoints/modules/boundaries without LLM calls across Python, TypeScript/JavaScript, Java, Go, Rust, C#/`.csproj`/`.sln`, `.proto`, OpenAPI specs, and infra/gateway configs; includes `coverage_diagnostics` in JSON output and renders collapsible `Coverage warnings` in Markdown when unsupported or route-less frameworks are detected or oversized files were skipped. Emits `markdown` (default), `json`, `both`, or `sarif` (SARIF 2.1.0) to stdout, and optionally writes `--json-out` (`pr-check-report.v1.json`), `--md-out`, and `--sarif-out`. With `--prev-comment <path>` (the previous sticky comment), the Markdown marks each finding `new` or `still there` and lists findings `Fixed since last push`. Exits `0` by default (`--fail-on none` / `--advisory`) or when clean, `3` when `--fail-on high|medium|all` is triggered, and `1` on runtime or argument errors (see [section 8.8 of the spec](docs/SPEC.md)). To run it on pull requests, call the reusable workflow `.github/workflows/pr-check.yml` (`uses: piyushkumarjiit/arch-indexer/.github/workflows/pr-check.yml@<sha>` with `arch_indexer_ref: <sha>`); it keeps minimal permissions (`contents: read`, `pull-requests: write`), passes the existing sticky comment as `--prev-comment`, archives `pr-check-report.v1.json` and `pr-check.sarif` as the `arch-indexer-pr-check-pr-<number>-<sha>` artifact, upserts the sticky comment, and enforces `fail_on` job failure (`high|medium|all`) on install or check failure after the comment is posted (keeping `fail_on: none` default advisory). Callers that want GitHub Code Scanning can upload the archived `pr-check.sarif` in a follow-up job with `security-events: write`:

  ```yaml
  upload-sarif:
    needs: arch-pr-check
    if: ${{ always() && !cancelled() }}
    runs-on: ubuntu-latest
    permissions: { actions: read, contents: read, security-events: write }
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: arch-indexer-pr-check-pr-${{ github.event.pull_request.number }}-${{ github.sha }}
          path: pr-check-artifacts
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: pr-check-artifacts/pr-check.sarif
          category: arch-indexer-pr-check
  ```

  [`arch-pr-check.yml`](.github/workflows/arch-pr-check.yml) is the dogfood caller.

  For a single-step setup inside an existing workflow job (without repeating the commit SHA), use the root composite action [`action.yml`](action.yml) on the `pull_request` trigger with `fetch-depth: 0` (do **not** use `pull_request_target`, which runs untrusted fork code with write permissions and secrets):

  ```yaml
  on:
    pull_request:

  jobs:
    pr-check:
      runs-on: ubuntu-latest
      permissions:
        contents: read
        pull-requests: write # omit if you do not want the sticky PR comment
      steps:
        - uses: actions/checkout@v4
          with:
            fetch-depth: 0
        - uses: piyushkumarjiit/arch-indexer@<sha>
  ```

  Grant only `contents: read` (plus `pull-requests: write` when the sticky PR comment is wanted). It fetches the existing sticky comment into `--prev-comment` when in a pull request and permitted; when the job token cannot read or write comments (for example, on a fork PR), the check still runs and writes the report to the job summary without failing for that reason. Optional `with:` inputs are `fail_on` (`none` default, `high`, `medium`, `all`), `docs_dir` (`docs`), `offline` (`true`), `max_depth` (`4`), `extra_forbid` (newline-separated `--forbid` rules) and `python_version` (`3.12`).
- **`describe check`**: Validates `docs/arch/descriptions.json` against `docs/arch/overview.json` and the indexed code, then writes its viewer twin `docs/arch/descriptions.js` on success. It enforces the bounded summary/details lengths, fresh-or-stale status, a non-empty in-repo citation inside the described entity's own files, span hashes for fresh entries, the flow title/step contract, and the plain-language jargon lint (with `[describe] allow_jargon` exemptions), and rejects keys for files, endpoints and symbols. Errors fail with exit `3`; see [section 8.4 of the spec](docs/SPEC.md).
- **`verify-claims gate`**: Gates `docs/DESIGN.md`, `docs/USER_GUIDE.md` and the descriptions against independent judge verdicts from one or more JSONL files. It refuses a judge from the writer model's family and any model name it cannot map unless `--writer-family`/`--judge-family` declares that family (every row needs an explicit `judge_model`), requires the requested number of distinct judges and a verdict for every planned claim, rejects duplicate verdicts from one judge for a claim, writes `verified_by` back into `docs/arch/descriptions.json` for judged entries, and fails with exit `3` on any claim contradicted or on a partial-plus-bad-citation rate above `--max-partial`. See [section 8.5 of the spec](docs/SPEC.md).

### Indexing

`index` discovers Python, TypeScript/JavaScript, Java (Maven/Gradle), Go, Rust and C# units plus infrastructure units with a pure-Python scanner, writes `<cache>/repos/<id>/index.db`, and prints a summary line followed by one tier line per unit, then a delta summary whose wording always agrees with the exit code, plus impacted- and missing-section counts when any remain (see [section 7.2 of the spec](docs/SPEC.md)). Re-runs are incremental: an unchanged unit is reused from `index.db` instead of being re-parsed, a changed unit re-parses only its changed files unless its build manifest changed or the unit is Tier 1 (SCIP indexes a whole unit at a time), and files whose references point at a removed or newly added symbol are re-indexed too, so a one-file edit no longer rebuilds the whole database. Switching `--include-tests` on or off between runs rebuilds the index once, because the stored rows depend on that scope. `--force-full` still rebuilds everything, and an `index.db` written by an older schema major is rebuilt once automatically. `--max-parallel-units N` runs up to `N` planned full units' Tier 1 indexing concurrently (default `1`; each concurrent unit holds its own Node/JVM heap, so raise it only within the host's RAM budget) and writes the resulting rows serially in deterministic unit order, so parallel and serial runs produce identical rows and `graph.json` (see [section 4.6 of the spec](docs/SPEC.md)). Language units use their pinned Tier 1 SCIP indexer when available (installed automatically by `toolchain ensure` unless `--offline` is passed; add `--fetch-runtime` to also fetch the pinned portable JDK/Maven/Gradle) and its runtime is available; otherwise they use the Tier 2 `tree-sitter` parser, while infrastructure units always use the pure-Python scanner. A root unit of loose Java, TypeScript or Go files with no build manifest (`pom.xml`/`build.gradle*`, `tsconfig*.json`, `go.mod`) skips Tier 1 entirely and is recorded with `fallback_reason=no_manifest`.

`--offline` keeps Rust and C# on Tier 2 (`fallback_reason=offline_unsupported`) without starting `rust-analyzer` or `scip-dotnet`, while other languages still run their compiler indexer offline. `--tier2-only` skips `toolchain ensure` and every compiler indexer (`fallback_reason=tier2_only`) and cannot be combined with `--strict-tier1` or `--strict-tier1-any`; [section 3.3 of the spec](docs/SPEC.md) has the full per-language matrix. Every file row records its `tier` (`scip` or `tree-sitter`) and, for a Tier 2 fallback, the `fallback_reason`; `query [<repo>] units` reports the same per unit, including the captured failure message, and `index` prints a loud warning when every file in a unit falls back (under `--tier2-only`, a single summary note instead). The summary splits unresolved references into external third-party symbols and in-repo symbols (the only class that signals a defect) while keeping `total_unresolved_refs` as the backward-compatible total; `master-index.json` carries the same `unresolved_external_refs`/`unresolved_in_repo_refs` split. Its file, symbol, reference, entrypoint, infra and unresolved counts are scoped exactly like `master-index.json` (test code excluded unless `--include-tests`), with the number of excluded test files printed beside them. The cache defaults to `${XDG_CACHE_HOME:-~/.cache}/arch-indexer`; set `ARCH_INDEXER_CACHE` or pass `--cache-dir` to override it.

Test files are indexed so `def` and `refs` stay traceable, but they are not architecture: unless `--include-tests` is passed, they produce no modules, entrypoint nodes, diagram domains, `master-index.json` modules or totals, work packets or delta entries. Committed test fixtures (`tests/fixtures/`, `test/fixtures/` and `__fixtures__/` directories) are not indexed at all unless `--include-tests` is passed, so they never appear in queries or trigger a SCIP build. Any `e2e/`, `e2e-*/`, `e2e_*/`, or `vendor/` directory is excluded by default even with `--include-tests` (and minified/bundled JS/TS files are skipped at unit discovery); the `[scope]` table below adjusts what is excluded. [Section 6.1 of the spec](docs/SPEC.md) lists the exact path patterns and `[scope]` glob rules.

Each run also writes `<cache>/repos/<id>/master-index.json`, the compact module, file, symbol, entrypoint and unresolved-reference summary that `plan` and the workers read. It then snapshots the indexed tree to `<cache>/repos/<id>/state.json` (file and symbol signatures, the module-to-section map and the hashes of generated diagram blocks; see [section 5.1 of the spec](docs/SPEC.md)) and diffs the snapshot against the previous run into `index-delta.json` and `impacted-sections.json` next to `index.db`:

- **First run** (no `state.json`, or `--force-full`): every non-test file is reported as added, every existing section is impacted (a canonical document with no sections contributes its full canonical outline), and `index` exits `2` (`DELTA_DETECTED`).
- **Unchanged repository with up-to-date documents**: the delta is empty and `index` exits `0` (`NO_CHANGES`), so no workers are needed.
- **Changes**: added/modified/deleted non-test files and symbols are reported. Deleted files are purged from every `index.db` table and every section citing them is impacted. Sections covering a module with new files or symbols are impacted through the stored module-to-section map, newly added modules without a covering section are listed under `missing_sections`, and an `AUTO-DIAGRAM` block edited since the last index marks its section impacted even when the source tree is unchanged.
- **Line-shift-only changes**: when the only difference is moved symbols (same body, visibility and decorators, unchanged file content signature, new line numbers; see [section 5.4 of the spec](docs/SPEC.md)), `index --auto-relocate-citations` rewrites the shifted `file:line` footnotes in `docs/DESIGN.md` and `docs/USER_GUIDE.md`, including footnotes that cite a call site rather than a definition, re-runs `check-citations` and updates `state.json`. Because diagram node ids embed source line numbers, the same run also regenerates the tool-generated `AUTO-DIAGRAM` blocks, so a pure line shift leaves both gates green. It exits `0` when no section remains impacted, `2` when a relocated document still has an impacted section (an edited `AUTO-DIAGRAM` block or a missing canonical section), and `3` (`VALIDATION_FAILED`) when citations still fail.

A required section whose body is still empty is impacted with the `empty_section` reason on every run, so an unchanged repository whose documents are not yet complete keeps exiting `2` until those sections are written.

Sections are read from existing documents through `<!-- SECTION:<id>:START -->`/`<!-- SECTION:<id>:END -->` markers, or from every `##` heading when a document has no markers; a start marker may carry the `:exempt` flag defined in [section 9.2 of the spec](docs/SPEC.md).

**Module identity.** Modules come from real structure, not one fixed package level: a JVM module directory (Maven reactor module or Gradle subproject) plus the package below it, otherwise the package path with source roots and a shared Python container package stripped, and any module larger than the planner's per-worker budget splits recursively into its subpackages. [Section 6.1 of the spec](docs/SPEC.md) owns the derivation. Override it with `arch-indexer index --module-depth N` (fixed depth, no adaptive split) or a `.arch-indexer.toml` at the repository root:

```toml
[modules]
depth = 2            # same as --module-depth (the flag wins)

[modules.map]
"services/billing" = "billing"   # path prefix -> module name (longest prefix wins)

[parts."billing"]
paths = ["services/billing/**"]   # path globs; a module joins the part matching most of its files

[viewer]
editor_url = "vscode://file/{abs_path}:{line}"   # {abs_path}, {file} and {line} are substituted

[describe]
allow_jargon = ["dto", "middleware"]   # terms exempt from the plain-language jargon lint

[style]
gate = "advisory"                      # off | advisory | error
min_units = 20                         # minimum sentences/paragraphs for non-zero max_pct checks
# term_sheet_max_symbols = 40; [style.length] / [style.max_pct] / [style.glossary] / [[style.vocabulary]] (see SPEC §8.7)

[arch.rules]
forbid = ["part:ui -> ds:postgres"]    # forbidden dependency rules enforced by check-arch

[sidecars.billing]
host = "billing.internal"              # outbound HTTP to this host links to svc:billing

[external_sinks.otds]
target = "ext:cfg:acme.otds"           # svc:<name> or ext:<name>
label = "OTDS Identity"
symbol = "*OtdsRestClient*"            # matchers: config_key, env_var, host, symbol, file (globs allowed)

[scope]
exclude_globs = ["tools/**"]           # paths left out of indexing and every architecture output
exclude_scripts = true                 # also exclude every scripts/ directory
include_globs = ["e2e/contracts/**"]   # wins over every exclusion, including default e2e/, vendor/ and tests
```

To keep this file outside the repository, pass `--config <path>` (accepted before or after any subcommand; the last one wins) or set `ARCH_INDEXER_CONFIG`; the flag wins over the variable, both replace `<repo>/.arch-indexer.toml` rather than merging with it, and a path that is missing or not a file exits `1` (see [section 7.1 of the spec](docs/SPEC.md)).

Parts are derived deterministically from deployable roots (`service`, `ui`, `worker`, `scripts`, `library` and `infra`), and an explicit `[parts."<name>"]` table wins over that derivation so a repository can name its own; `[viewer] editor_url` is the template the viewer uses to link evidence rows to an editor; its scheme must be one of the accepted schemes listed in [section 6.3 of the spec](docs/SPEC.md), and an unsupported scheme fails config load and never renders as a link. `[describe] allow_jargon` exempts repository vocabulary from the `describe check` jargon lint.

`plan` marks a packet `"over_budget": true` and warns on stderr when a module cannot be split further (see [section 9.2 of the spec](docs/SPEC.md)).

Boundary and entrypoint classification is data-driven as well: the built-in rules live in `src/arch_indexer/rules/*.toml`, and the same `.arch-indexer.toml` can replace a rule by `id` or add repository rules through `[[rule]]` tables or the `[boundaries."<package>"]` shorthand. `[graph] dispatch_fanout_cap` (default `5`) bounds how many implementing methods one interface call may expand to in `graph.json`, `query flow-trace` and `query reach` when every implementer sits in the interface's own build unit; an interface implemented from another unit is an extension point and always expands in full, and a family with `*register*`-decorated implementers expands only to those implementers, up to 50, regardless of the cap; `.arch-indexer.proposals.toml` is never loaded automatically.

`--docs-dir` selects where the generated artifacts (`docs/graph.json`, `docs/flow-viewer.html`, the `docs/arch/` summary-plus-detail bundle and `docs/arch/dependencies.json`) are written, and where documents are read from and citations relocated. `--offline --strict-tier1` exits `4` only when a required Tier 1 indexer or its runtime is not available; runtime failures such as OOM, timeout, missing `node_modules`, unresolved Maven/Gradle artifacts or a failed build fall back to Tier 2 with the `fallback_reason` recorded. `--strict-tier1` without `--offline` also falls back to Tier 2. `--strict-tier1-any` is the stricter form: online or offline, it exits `4` when any unit whose language has a Tier 1 indexer falls back for any reason, and it resolves every unit before touching the stored index, so an existing `index.db` is left intact.

Maven builds run offline (`-o`) by default so a missing private artifact falls back instead of stalling on the network. When a cold or partial local repository defeats that, `--maven-online` drops `-o` and repeatable `--maven-arg=<arg>` forwards extra arguments to Maven (for example `--maven-arg=-Dmaven.repo.local=/path/.m2 --maven-arg=--also-make`); write `--maven-arg=<arg>` with `=` when the argument itself starts with `-`. Because each Java unit builds one module directory outside reactor context (unless the Maven reactor run covers it), dependencies on sibling modules must already be in the local repository: prime it once, online, with `arch-indexer toolchain prime --repo <repo>` (the repository's resolved Maven runs `-B -DskipTests clean install`, which also fetches `maven-clean-plugin`), or run the repository's own Maven with `mvn -q -DskipTests install`, and use `--maven-online` or a primed `--maven-arg=-Dmaven.repo.local=...` when the default `~/.m2` is not it. If an offline run still fails only because `maven-clean-plugin` cannot be resolved, `clean` is retried once without it after removing `target/classes` (and `target/test-classes` with `--include-tests`); a failed retry records `maven_clean_plugin_offline`.

Units run `clean compile -DskipTests`, so `src/test` sources are not compiled. With `--include-tests` the goal becomes `clean test-compile -DskipTests` and test files can reach Tier 1; the tier consequence is that a module whose test sources do not compile (for example a test-scoped dependency missing from the offline repository) fails as a whole and falls back to Tier 2, main sources included. Without `--include-tests` nothing changes.

Each module normally costs its own Maven and scip-java JVM start-up. For multi-module repositories with `<modules>` in the root `pom.xml` (top-level or 1-level nested), Maven reactor mode is auto-enabled by default: one scip-java run at the reactor root (with the same `--maven-arg`, `--maven-online` and test-compile settings) whose output is split per module (pass `--no-maven-reactor` to disable). A module is only read from that output when its files actually appear in it; a failed run, an exit 0 without a `.scip` (which scip-java does for some `packaging=pom` aggregators), or modules missing from the output are reported on stderr and indexed with the per-module run instead, so nothing silently produces no index. Passing `--maven-reactor` without a multi-module root `pom.xml` emits a stderr note and indexes per module.

Gradle Java projects (`build.gradle`, `build.gradle.kts`, `settings.gradle`, `settings.gradle.kts`) run `scip-java index --build-tool=gradle` with `--no-daemon clean compileJava` (plus `compileTestJava` with `--include-tests`) and `--offline` by default; a subproject is always built from its Gradle root with project-qualified tasks (`:sub:clean :sub:compileJava`), so `./gradlew` is found in the directory Gradle is launched from. `--gradle-online` drops `--offline` and repeatable `--gradle-arg=<arg>` forwards extra Gradle arguments. Multi-project Gradle builds automatically run `scip-java` once at the `settings.gradle*` root and split the output per subproject, falling back to per-subproject runs if the root run fails or omits a subproject. `arch-indexer toolchain prime --repo <repo>` runs `./gradlew` or `gradle` with `--no-daemon classes testClasses` online to populate the local Gradle cache for later `index --offline` runs.

`ensure` needs host `node`/`npm` for the Python and TypeScript indexers, host `java` (plus `mvn` for Maven builds, or `./gradlew` / `gradle` for Gradle builds) for `scip-java`, and host `go >= 1.21` for `scip-go`. `ensure` does not install the C# and Rust Tier 1 indexers: install `scip-dotnet` yourself (`dotnet tool install`, host `dotnet >= 8.0`) and `rust-analyzer` (`rustup component add rust-analyzer`, host `cargo >= 1.75`); without them those languages use Tier 2. A missing runtime with no usable portable alternative is reported as a warning; `index` then either falls back to Tier 2 tree-sitter indexing for that language or, under `--offline --strict-tier1`, exits `4`. For Java repos, pass `--fetch-runtime` to download the pinned Eclipse Temurin JDK 17 into `<cache>/runtimes/` when host `java` is missing or older than the minimum, Apache Maven 3.9 when the repo contains a `pom.xml` and host `mvn` is missing or unusable, and Gradle 8.9 when the repo contains Gradle build files without `./gradlew` and host `gradle` is missing; each archive's SHA-256 is verified before safe extraction. A host `mvn` below the repository's `RequireMavenVersion` range (`pom.xml`) is rejected as unusable, and `toolchain status` names the mismatch (`repo requires [3.9.0,4.0.0)`) instead of reporting the host as OK; `--fetch-runtime` then fetches and prefers the pinned portable Maven when the pinned 3.9.16 itself satisfies that range. A host that satisfies the repository but is below the pinned Maven version stays usable and is only noted in `toolchain status`. Host runtimes are still preferred when they are usable (see Disagreement 1 in [docs/SPEC.md](docs/SPEC.md)). The flag governs downloads only: a runtime already downloaded and verified is reused by later `ensure` runs without it, and `ensure` prints one line per portable runtime saying whether it was downloaded or reused.

```bash
arch-indexer toolchain ensure --repo /path/to/java/repo --fetch-runtime
```

### Planning

`arch-indexer plan <repo> [--by parts|modules] [--max-lines-per-worker 15000] [--max-symbols-per-worker 800] [--max-sections-per-worker 3]` partitions the impacted documentation sections and oversized modules reported by the last `index` run into bounded, disjoint work packets written to `<cache>/repos/<id>/work-plan.json`. It reads `impacted-sections.json`, `master-index.json` and the `docs/graph.json` graph, and uses the `docs/arch/overview.json` parts when they exist; it exits `1` when a required input is missing. `--by` selects the planning axis: `parts` is the default whenever the bundle holds at least two derived parts, and `modules` remains available (and is the fallback for smaller repositories); `--by parts` without part data exits `1`. Parts-first planning shards `DESIGN.md` §2 into one packet per part and carries the part's verified descriptions into the packet; `work-plan.json` records the chosen `axis`, and each packet may add `assigned_parts` and `verified_descriptions` to the common fields (target document, canonical section identifiers, assigned modules, cited files, secret-masked source excerpts, delta slice, pre-rendered diagram identifiers and a unique draft path under the run's docs directory, `docs/.drafts/<packet_id>.md` by default). On an incremental run an empty delta slice is not dispatched, so a one-module edit does not produce a worker per untouched module slice. Structural work (a missing or empty section, or an edited `AUTO-DIAGRAM` block) is exempt because it needs a worker even when the source tree has no delta; first runs keep every packet and a fully up-to-date run emits none.

### Assembly

`assemble` turns worker drafts into the canonical documents. It starts a missing `docs/DESIGN.md` or `docs/USER_GUIDE.md` from the packaged skeleton, then replaces only the per-packet slices this run drafted, leaving sibling slices and untouched sections in place, renumbers footnotes globally, fills diagram slots from `--diagrams`, and runs the validation gates (`check-citations`, `check-mermaid`, and `check-style` controlled by `--style-gate` / `[style] gate`, defaulting to `advisory` which prints the compliance table without failing or retaining drafts; `error` retains drafts and exits `3` on style failure; `off` skips `check-style`). Because a document started from the skeleton is mostly empty, that citation gate tolerates empty sections; the following `index` run re-impacts them with `empty_section` instead. When `docs/graph.json` exists, `assemble` then rewrites every `AUTO-DIAGRAM` slot in `docs/DESIGN.md` to that graph's deterministic diagrams: graph output takes precedence over `--diagrams` (so the flag is optional), missing `flow-<domain>` slots are inserted and slots the graph does not produce are dropped. Consumed drafts are deleted only when every enforcing gate passes; a failed gate exits `3` and keeps them. `--remove-slice` retires the slice of a packet that no longer exists (a deleted or re-sharded module). `--drafts-dir`, `--docs-dir` and `--diagrams` paths resolve against the target repository, never the current directory, and the drafts directory must live inside it, but must not be the repository root, equal the docs directory, or contain it. Running `assemble` before any drafts exist is a bootstrap step: it creates the in-repo drafts directory, prints the draft-packet contract and the section ids still without body text, and exits `0`. A missing `docs/DESIGN.md` or `docs/USER_GUIDE.md` is skipped consistently by the gates rather than failing them, and `assemble` reports the citations/mermaid skip once. The draft file format is specified in [docs/SPEC.md](docs/SPEC.md) §9.2.

### One-step documentation generation

`docs generate` runs the whole documentation pipeline (`index`, `describe`, `plan`, LLM-written drafts, `assemble`) and sends gate failures back to the LLM for up to `--max-retries` repair rounds; it is the only command that makes LLM calls. Configure the provider with flags or environment variables: set one of `OPENAI_API_KEY`, `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) or `ANTHROPIC_API_KEY`, or point `ARCH_INDEXER_LLM_BASE_URL` (or `OPENAI_BASE_URL`) at an OpenAI-compatible endpoint; `ARCH_INDEXER_LLM_PROVIDER`, `ARCH_INDEXER_LLM_MODEL` and `ARCH_INDEXER_LLM_API_KEY` override the inferred provider, default model and key. Drafts are written to the cache directory `<cache>/repos/<id>/drafts/`, not the target repository. A local OpenAI-compatible server (a localhost or loopback base URL) defaults to one worker and a 600-second request timeout; `--resume` continues an interrupted run from its per-packet checkpoint. `--verify-claims` adds a cross-family check after assembly: a judge LLM configured with `--judge-provider`, `--judge-model` and `--judge-base-url` (which ignore the `ARCH_INDEXER_LLM_*` variables) checks every planned claim, and `verify-claims gate` must pass; a judge from the writer model's family is refused before any LLM call. Provider resolution and exit codes are specified in [section 7.1 of the spec](docs/SPEC.md).

### Graph and flow viewer

`arch-indexer index` exports the deterministic SPEC 6.1 graph to `docs/graph.json`, writes `docs/flow-viewer.html` and the `docs/arch/` summary-plus-detail bundle from the same payload, and writes the package dependency catalog to `docs/arch/dependencies.json`. The graph is built only from `index.db` plus the repository name, git HEAD, the resolved test scope, the repository's `.arch-indexer.toml` overrides and its `package.json`/`pyproject.toml` project names (source files are re-read for default-argument resource values, host bindings and receiver type bindings), with sorted modules, nodes, edges, data stores, external sinks, sidecars and shared resources, so repeated runs over an unchanged repository produce byte-identical files. Each module carries its majority `tier` plus a `tier_mix` of per-tier file counts, and `tier_summary` reports `total_files` and `excluded_test_files` so its counts agree with the modules and tier table. The indexer records entrypoint auth guards, indexing tiers, data-store/external-sink evidence and the matched `rule_id`, and counts unresolved references. The graph also carries a `files[]` entry for every in-scope file (module, language, tier, line count, infra flag and symbols), a `confidence` on every node and edge, `registers` edges for callbacks passed as arguments, and `boots` edges from an application start to the scheduled, event, queue and runner entries it launches; code with no function owner gets a synthetic `<module>` or block symbol so its calls and registrations stay attached. `graph.json` is the single input for Mermaid generation and drives the `docs/arch/` bundle, which adds the derived parts, symbol docstrings and per-part chunk split from the same index.

Cross-component connectivity is part of that payload: `implements` edges connect in-repo types to their interfaces, a call to an in-repo interface expands through polymorphic dispatch up to the fan-out cap unless an implementer sits in another build unit (a cross-unit extension point always expands in full), frontend API callers link to the backend routes they call, and the `resources` array records shared `res:<kind>:<value>` artifacts with the writers and readers found in different modules or entry roots. Infrastructure services the repository does not own become `sidecar` nodes (`svc:*`) with `http_request` edges — a service with an in-repo `build:` context, or with a service, container or image name matching a non-root part or stable project name (Compose `name:`, `package.json` or `pyproject.toml` name), is the repository's own and is left out — and the `sidecars` array keeps the image and each site that binds it. The dependency catalog groups imports, unresolved references and build manifests into sorted packages with capped sites and the matched boundary rule; [section 6.1 of the spec](docs/SPEC.md) owns the graph schema and [section 6.4](docs/SPEC.md) the catalog.

The same payload generates the Mermaid diagrams. When the bundle holds two or more derived parts (parts-first docs mode), `module-overview` is a `flowchart LR` of parts (child modules appear in each part label) plus data stores, external sinks, sidecars and shared resources, and each part with entrypoints gets one boundary-centred `flow-<part-slug>` diagram with at most its top three flows; otherwise the diagrams are `module-overview` over modules and one `flow-<domain>` diagram per entrypoint domain (`flowchart TD` from entrypoints through services to data stores and sinks). Generation is deterministic and respects the generator's fixed node/edge budgets (35 nodes and 60 edges); when a graph exceeds a budget, service nodes are aggregated to their modules (keeping the dominant module) and entrypoints are capped so call edges always remain, with a note pointing at `docs/flow-viewer.html`. [Section 6.2 of the spec](docs/SPEC.md) defines the exact collapse and truncation rules. `check-mermaid` regenerates each `AUTO-DIAGRAM` block from `docs/graph.json` (using the same parts-first mode) and fails on any manual edit or missing block.

The viewer is written to `docs/flow-viewer.html` and by default is the v2 React Flow + ELKjs app: the pre-built assets ship in the package (rebuild them with `make viewer`), the page embeds `docs/arch/overview.json` and loads one JSONP detail chunk per part from `docs/arch/chunks/`, so it opens over `file://` with no server and no network while each file stays small. When `describe check` has emitted the real `docs/arch/descriptions.js`, nodes and the inspector show the plain-language summary (a `stale` badge and dimmed card when `index` marked the entry stale), and the flow banner shows the flow title and per-step narration. It drills from the overview (parts and boundaries, with the summary panel) into a part (the `Used by` / `Inside` / `Uses` bands drawn from the real partition bounds), then group, file and symbol (a call tree to depth 3), folding anything past the 300-node cap of a view into a `+N` node whose items the inspector lists as jump links. One merged edge is drawn per node pair and filtered by the control, data and integration layers (runtime joins once an overlay exists), with the per-kind breakdown in the edge inspector; flows play from a banner with `Follow step` on by default, `changed`/`new` badges come from the delta, and the Tier-2 warning collapses to a pill (its module chips capped at 12 plus `+N more`) but never disappears, as does the coverage banner listing unsupported frameworks and skipped oversized files from `coverage_diagnostics`. `--viewer v1` writes the older self-contained vanilla-JS viewer (`arch_indexer.viewer.render_viewer`) instead, which embeds `graph` and exposes a "Load `graph.json`" file picker so any standalone graph can be opened without a web server; `index` falls back to it when the pre-built v2 assets are missing. See [section 6.3 of the spec](docs/SPEC.md) for the full viewer contract.

### Deep dataflow

Deep dataflow is opt-in and offline. Install an engine once with `arch-indexer toolchain ensure --with opengrep` (the default; LGPL-2.1, no JDK needed) or `--with joern` (Apache-2.0, JDK 17 or newer; add `--fetch-runtime` to download the pinned portable JDK), then run `arch-indexer dataflow <repo>` after `index`. It analyses the in-scope entrypoints `index` found in Python, TypeScript and Java and stores each entry-to-boundary taint path in `dataflow_edges` plus `docs/arch/dataflow.v1.json` (and its JSONP twin `.js`); the viewer's Data-Flow layer and inspector then list each path with its `file:line` steps and `payload_hint`. Neither engine is linked or bundled: both run as isolated subprocesses in a clean environment. `--entry <id>` (repeatable) and `--max-entries` narrow a run; `--engine joern` selects Joern, `--no-interfile` restricts Opengrep to intra-file taint, `--format sarif` / `--sarif-out <path>` emit SARIF 2.1.0 with `codeFlows`, and a missing engine or Joern JDK exits `4`. [Section 7.1 of the spec](docs/SPEC.md) owns the full contract, including what a full, `--entry`-narrowed or `--max-entries`-capped run replaces or keeps.

### Runtime overlay and live viewer

`arch-indexer trace ingest` joins runtime spans — an OTLP JSON or protobuf file, an OTel Collector file-exporter JSON/JSONL file, a read-only Jaeger `/api/v3/traces` query, or the secret-masked spans `debug listen` recorded in the cache `runtime.db` (`--from-runtime-db`) — onto the `docs/arch/` bundle written by `index`, and writes `docs/arch/runtime-overlay.v1.json` plus its `window.__ARCH_RUNTIME__` sidecar. Spans match by ranked tier (code location or exception frame, normalised HTTP route, database/messaging peer, then service name); `--path-prefix-map SRC=DST` maps instrumented container paths onto repository paths. A run where fewer than 10% of spans match at the code, route or peer tier (service-name matches do not count; an empty input also fails) exits `3` and prints the top unmatched span names. The overlay never changes `graph.json`, the static `docs/arch/` bundle or `flow-viewer.html`, and a re-index resets the sidecar to a `null` stub when no overlay JSON exists.

The v2 viewer loads the overlay through **Load Runtime** (a file picker) or from the `runtime-overlay.v1.js` sidecar, and on an HTTP-served page **Live poll** re-reads `docs/arch/runtime-overlay.v1.json` every 1.5 seconds, turning itself on when the page is served by `arch-indexer serve` with a live overlay. A **Live Errors** pill counts the overlay's error spans and lists the most recent ones; clicking one replays its trace. With an overlay loaded, the Runtime layer colours nodes by p95 latency and errors, shows the match tier and error count, draws runtime-only edges as dashed drift, adds exception types and frames to the inspector, and offers trace replay, where clicking an error span's exception frame jumps to its symbol and shows its `file:line` in the inspector. `arch-indexer serve` is an optional read-only (GET/HEAD) localhost server for live debugging: it serves the docs directory, by default at `http://127.0.0.1:8765/flow-viewer.html`, and can poll Jaeger in memory with `--jaeger`/`--service` (every 15 seconds by default) or, with `--from-runtime-db` or automatically when the cache `runtime.db` exists, re-join the spans `debug listen` records (checked every 0.5 seconds by default), serving the live overlay with `Cache-Control: no-store`. [Section 6.3 of the spec](docs/SPEC.md) owns the overlay and server contract.

### Querying

`query` takes an optional `<repo>` path as its first argument (omitting it means the current directory, so the action comes directly after `query` and options follow the action) and opens `<cache>/repos/<id>/index.db` read-only, printing deterministic, line-oriented rows with `path:line`; add `--json` for structured output. Run from a subdirectory of an indexed repository and it walks up to the nearest indexed ancestor, noting the index it used on stderr; `file-symbols` paths resolve against that repository root, falling back to cwd-relative. When no ancestor is indexed, the error advises indexing from the git repository root, or from the path you passed when it is not inside a git checkout. The cache location follows the same rules as `index`, so pass the same `--cache-dir` when one was used. Every command exits `1` with a clear message when the index is missing or the symbol, file, module or entrypoint is unknown. `refs` and `reach` also warn on stderr (and add a `warnings` array with `--json`) when the repository HEAD has moved past the commit the index was built at, so results from a stale index are not mistaken for current. [Section 7.1 of the spec](docs/SPEC.md) owns the discovery and path-resolution rules.

- `def <symbol>` resolves an exact fqname, then an exact name, then a dotted suffix; `Owner#member`, `Owner::member`, a trailing `(args)` signature and a Go import path under an indexed `go.mod` module (`example.com/svc/internal/store.(*Repo).Get`) are accepted too, and `path/to/File.ext:LINE` resolves to the innermost enclosing function, method or class. A miss exits `1` with the normalised form and up to five `Did you mean:` candidates.
- `refs <symbol> [--limit 100] [--kind <k>[,<k>...]] [--no-members] [--via-dispatch] [--include-tests]` lists calls, reads, writes and type references, adding imports with `--kind import` or `--kind all`, and names the enclosing caller on every row as `path:line kind symbol_fqname <- caller` (`<- ?` when no symbol encloses the line; `--json` adds `caller`); the limit caps output (`--json` reports the untruncated `count` and `truncated`). A resolved `class`/`interface` also lists calls to its members unless `--no-members` is passed, and `--via-dispatch` adds the callers of the methods it overrides and of its supertypes' same-named methods. It accepts the same symbol spellings as `def` and can also resolve a symbol known only from its references, such as a third-party callee. A name matching several fqnames prints a `# <n> refs across <k> symbols` header (`--json` adds `ambiguous` and per-symbol `symbols`). When a resolved definition has no in-scope reference rows, Tier-2 receiver-text keys such as `svc.submit` or `Svc().submit` are matched by name, opening with `# matched by name (receiver unresolved in Tier-2 index)` (`--json` adds `"match": "name"` to the result and each such row). A symbol with no in-scope references exits `0` printing `# 0 references to <fqname>` and, when it overrides or implements another symbol, a `# overrides <target> (...)` pointer to where the callers are. A reference located in a test file is neither returned nor counted unless `--include-tests` is passed.
- `file-symbols <rel-path>` lists the symbols defined in one indexed file.
- `entrypoints [--module <mod>] [--limit 100] [--kind <k>[,<k>...]] [--grep <substr>] [--include-tests]` lists detected entrypoints (HTTP routes, CLI/process mains, workers/queues, events, scheduled jobs, gRPC services, SPA routes/UI roots, and frontend API callers — see [section 4.5 of the spec](docs/SPEC.md) for the full list of supported languages and frameworks) with their numeric `id`. Output is capped at `--limit` (default `100`), with optional `--kind` and case-insensitive `--grep` filters; `--json` reports the untruncated post-filter `count` plus `returned`, `limit` and `truncated`, and truncated runs warn on stderr. Each row reports the discovery `line` and the definition `symbol_line` that citations must use; text output adds `symbol_line=<n>` when it differs. See [sections 7.1 and 8.2 of the spec](docs/SPEC.md) for both fields and the citation rule.
- `units` lists every indexing unit with its file count, tier, fallback reason and the captured fallback message (truncated), which is how a silent all-Tier-2 Java fallback is diagnosed.
- `module-summary <mod> [--section files|symbols|entrypoints|all] [--limit 100] [--include-tests]` prints a bounded module summary by default: file, symbol and entrypoint counts, `symbols_by_kind` counts, the 20 largest files by `line_count`, and the first 20 entrypoints. Pass `--section <section>` to list one section's rows (capped at `--limit`) or `--section all` for all three sections each capped at `--limit`. Both this command and `entrypoints --module` accept the `mod:<key>` id or bare module key used by `docs/graph.json`, `master-index.json` and `work-plan.json`, and a dotted package namespace such as `pkg.mod`.
- `flow-trace <entrypoint-id> [--depth 6] [--include-tests]` walks the call graph breadth-first from the entrypoint's symbol, printing the root as `0 file:line symbol` and each call as `depth file:line caller -> callee`. It follows the same cross-component edges as `graph.json`: a call to an in-repo interface expands through its `implements`/`overrides` relations (bounded by the repository's `[graph] dispatch_fanout_cap` unless an implementer sits in another build unit), `registers` callbacks and `boots` triggers are followed, and a frontend API caller links to the backend route it calls. A `main` or CLI entrypoint roots at its synthetic module/`__main__` block and a route-literal handler at its synthetic route block, so a handler is not rooted at a local variable bound inside it; otherwise the trace roots at the innermost enclosing function, method, class or named variable binding, and an entrypoint with no indexed enclosing symbol (for example a module-level TypeScript `fetch`/`axios` call) fails instead of guessing a root. It stops at a bounded depth and marks callees that have no definition in the index and match the known data-store or external-sink client symbols (kept in `src/arch_indexer/known_symbols.py`) as `[datastore]` or `[external-sink]`. Callees defined in the repository are always expanded, never marked. A call edge located in a test file is not followed unless `--include-tests` is passed, and a test-file entrypoint cannot start a trace.
- `reach <symbol> [--max-depth 12] [--max-chains 20] [--kinds <k>[,<k>...]] [--include-tests]` walks the call graph backwards from a symbol to the entrypoints that reach it, printing one line per chain from entrypoint to target with `file:line` hops and the count of dropped dispatch expansions. A class, interface or enum target expands to its in-scope methods, `--kinds` filters entrypoint kinds, and `--json` reports the untruncated `count` plus `returned`, `limit` and `truncated`. [Section 7.1 of the spec](docs/SPEC.md) owns the resolution, budget and JSON contract.
- `arch-map [--max-tokens 2000] [--focus <prefix>] [--include-tests] [--docs-dir docs] [--json]` emits a deterministic, token-budgeted architecture overview of parts, modules, entrypoints, and boundary dependencies for coding agents.
- `inventory [--kind <k>[,<k>...]] [--unauthenticated-only] [--mutating-only] [--datastore <id>] [--max-depth 6] [--format text|json|csv] [--limit 100] [--include-tests]` lists discovered entrypoints alongside auth guards and reachable data-store/external-sink boundaries.
- `coverage [--docs-dir docs] [--json]` reports manifest-detected frameworks that yielded zero routes (`framework_detected_no_routes`), yielded routes in fewer than 25% of at least 4 route-like files extracted fewer than 25% of the route-registration calls in a small router, or yielded 1 to 4 routes while the unit shows evidence of more (`low_route_coverage`), or lack built-in route extraction (`unsupported_framework`), plus files over 2 MiB that the repository datastore scan skipped (`file_scan_skipped`).
- `frameworks [--format text|json|markdown]` prints the unified framework support matrix across language plugins, IDL sources (OpenAPI, Protobuf/ConnectRPC/gRPC), and declarative `routes.toml` packs.

Test files are outside the default architecture scope (see [Indexing](#indexing)); `entrypoints`, `module-summary`, `refs`, `flow-trace` and `reach` include them when `--include-tests` is passed. Run `arch-indexer agent-guide [--repo <path>]` (or load [`skills/arch-indexer-coding/SKILL.md`](skills/arch-indexer-coding/SKILL.md)) for a <= 40-line coding-agent cheat sheet covering recipes, symbol forms, trust cues, and don'ts.

## Firstmate Integration

For multi-worker automated execution, see the Firstmate skill definition at [`skills/arch-indexer/SKILL.md`](skills/arch-indexer/SKILL.md). It specifies the 4-step conflict-free parallel workflow: toolchain preparation, indexing with exit-code branching, optional plain-language description planning, bounded worker drafting in isolated branches, deterministic single-worker assembly with citation and diagram validation, and cross-model claim verification before commit.

## Status

In development. Implemented slices include: toolchain management (`toolchain status|ensure|prime`), two-tier indexing (`index` with Tier 1 SCIP, Tier 2 `tree-sitter`, declarative `routes.toml` packs, OpenAPI 3.x / Swagger 2.x, and Protobuf `google.api.http` + ConnectRPC/gRPC route ingestion), incremental delta detection, deterministic `docs/graph.json`, `docs/arch/` bundles, and offline `docs/flow-viewer.html`, coding-agent setup (`init`, `agent-guide`, 14-tool stdio `mcp` (plus two runtime tools), `query` including `arch-map`, `inventory`, `coverage`, and `frameworks`), zero-LLM CI/PR gates (`pr-check`, `check-arch`, `check-citations`, `check-mermaid`, `check-style`), AppSec exports (`export openapi`, SARIF 2.1.0 across `check-arch`/`pr-check`/`dataflow`, opt-in Opengrep/Joern `dataflow`), runtime overlays (`trace ingest`, `serve`), a passive local OTLP collector (`debug listen`), and external-orchestrator documentation planning/assembly/verification (`plan`, `assemble`, `describe`, `verify-claims`), and opt-in one-step LLM documentation generation (`docs generate`). The working specification is committed at [docs/SPEC.md](docs/SPEC.md).

## License

`arch-indexer` is licensed under the Business Source License 1.1 (`BUSL-1.1`), Copyright (c) 2026-2027 Caldvik LLC. See [LICENSE](LICENSE).

- **Free production use:** permitted for organizations with less than US$10,000,000 total annual revenue (with a 90-day grace period after crossing that threshold).
- **Commercial licence required:** required for organizations at or above US$10,000,000 annual revenue, or for offering `arch-indexer` to third parties as a hosted, managed, or commercial code-indexing or code-intelligence service.
- **No AI/LLM training:** using any part of the Licensed Work (source code, documentation, or comments) to train, fine-tune, distill, or evaluate any ML model or AI agent, or to build a dataset for such use, is prohibited (see [ai.txt](ai.txt) and [LICENSE](LICENSE)).
- **Change license:** each release converts to Apache License, Version 2.0 on the third anniversary of its first public distribution.
