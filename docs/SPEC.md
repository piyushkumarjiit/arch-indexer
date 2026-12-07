# Specification: `arch-indexer`

## 1. Objective & Design Principles

`arch-indexer` is a **standalone Python CLI package** in its own repository with zero dependency on Firstmate. It deterministically indexes multi-language codebases (Python, TypeScript, Java (Maven and Gradle), Go, plus infrastructure files), tracks deltas, exports a control- and data-flow graph, renders Mermaid diagrams and an offline HTML viewer, and verifies documentation citations—all with **zero LLM tokens**.

A thin Firstmate skill invokes `arch-indexer` and instructs the Firstmate orchestrator to dispatch bounded, parallel documentation workers that write prose explanations on top of the deterministic index, graph, and diagrams.

### Hard Constraints
- **Two document types only**, written as direct, readable human prose:
  1. **Technical Design Document** (`docs/DESIGN.md`)
  2. **User Guide** (`docs/USER_GUIDE.md`)
- **Footnoted traceability**: every technical claim cites `file:line` and symbol name in footnotes or a references block so prose remains clean.
- **No LLM-authored graphs or diagrams**: graph JSON, Mermaid diagrams, and the interactive viewer are generated strictly by deterministic code.
- **Network isolation**: only toolchain installation and priming (`arch-indexer toolchain ensure` and `arch-indexer toolchain prime`, including the automatic ensure that `arch-indexer index` runs unless `--offline` is passed), the explicit `index --maven-online` / `index --gradle-online` opt-ins, and the read-only Jaeger `/api/v3/traces` GET that `trace ingest --jaeger` or `serve --jaeger` performs against the URL the user supplies may access the network. Indexing with `--offline`, the default Maven `-o`, and the default Gradle `--offline`, querying, planning, diagram rendering, assembly, and validation run 100% offline.
- **No MCP servers by default (optional local stdio MCP server)**: agent lookups use the local `arch-indexer query` CLI, or the optional, zero-network, strictly read-only local stdio MCP server (`arch-indexer mcp --repo <path>`) over persisted `index.db` and `graph.json` (zero network listeners, zero LLM calls).
- **Memory-safe on 7 GB RAM hosts (~5 GB free)**: bounded, configurable Node/JVM heap limits and per-package indexing units.
- **No target dependency installation by default**: target projects (including heavy GPU/ML Python repos or private-artifact Maven repos) are never `pip install`ed or forced to fetch private dependencies; unresolved references are recorded rather than failing the run. The only exceptions are the explicit, opt-in `arch-indexer toolchain prime`, which runs the target's own Maven `clean install` or Gradle `classes testClasses` online to prepare offline Java indexing, and `index --maven-online` / `index --gradle-online`, which drop Maven's `-o` / Gradle's `--offline` for that run.
- **No volatile caches in target git repositories**: SQLite indexes, raw `.scip` files, and work caches live outside the target repo in a tool-local cache directory.

---

## 2. Repository & Directory Layout

### 2.1 Standalone `arch-indexer` Repository
```text
arch-indexer/
├── pyproject.toml                   # Python >=3.11 package, CLI entry point `arch-indexer`
├── src/arch_indexer/
│   ├── toolchain.toml               # Pinned external indexer versions & SHA-256 checksums (package data)
│   ├── core/                        # Shared leaf layer (see the note below this tree)
│   │   ├── config.py                # Cache paths, memory limits, worker and diagram budgets
│   │   ├── version.py               # Package version constant
│   │   ├── plugin_types.py          # IndexingTier enum, IndexUnit/IndexResult, ecosystem mapping
│   │   ├── scip_pb2.py              # Generated SCIP protobuf message bindings
│   │   ├── columns.py               # UTF-8 byte-offset to str-index helper for stored spans
│   │   ├── ast_roles.py             # Tree-sitter per-occurrence reference-role classifier (RefRole)
│   │   ├── graph_io.py              # Git HEAD lookup and graph.json read helpers
│   │   ├── markdown_utils.py        # Markdown line splitting, fenced-code & comment masking
│   │   ├── masking.py               # Secret masking & descriptions.js serialization
│   │   ├── toolchain.py             # Language detection, pinned tool installation & Maven/Gradle priming
│   │   ├── maven.py                 # Maven RequireMavenVersion ranges parsed from pom.xml
│   │   ├── store.py                 # SQLite schema, table registry & incremental record persistence
│   │   ├── entrypoints.py           # Typed read boundary over the entrypoints table (list, get & count helpers)
│   │   ├── graph_rules.py           # Deterministic data-store/sink classification rules
│   │   ├── symbol_roles.py          # Deterministic SymbolRole classifier (controller, service, repository, ...)
│   │   ├── rule_engine.py           # TOML boundary/entrypoint rules, repo overrides & evaluators
│   │   ├── packages.py              # Canonical package roots for anchored boundary rules
│   │   ├── module_identity.py       # Module naming, budget-driven subpackage split & overrides
│   │   ├── boundaries.py            # Data-store/sink collection, repository-store inference & Java send-wrapper attribution
│   │   ├── receiver_types.py        # Intra-file receiver-type propagation for unmatched Tree-sitter call facts
│   │   ├── parts.py                 # Deployable parts (part:<slug>) from modules, manifests, entries & infra
│   │   ├── bundle.py                # Summary-plus-detail bundle: overview.json, chunks/*.js, search & vendor
│   │   ├── mermaid_gen.py           # Deterministic Mermaid diagram generator
│   │   ├── route_link.py            # Frontend-to-backend route matching
│   │   ├── js_url.py                # JS/TS URL-argument and config-object scanning for HTTP wrapper detection
│   │   ├── http_wrappers.py         # JS/TS HTTP client wrapper detection (multi-hop & object-literal) and synthetic frontend callers
│   │   └── source_scope.py          # Path classification: test-vs-product, JS/TS extensions & tool config files
│   ├── cli.py                       # CLI commands and exit codes
│   ├── plugins/
│   │   ├── base.py                  # LanguagePlugin interface (re-exports the core plugin types)
│   │   ├── scip.py                  # Streaming SCIP protobuf ingest feeding the language plugins
│   │   ├── python_plugin.py         # Tier 1: scip-python | Tier 2: tree-sitter-python
│   │   ├── typescript_plugin.py     # Tier 1: scip-typescript | Tier 2: tree-sitter-typescript
│   │   ├── java_plugin.py           # Tier 1: scip-java | Tier 2: tree-sitter-java
│   │   ├── go_plugin.py             # Tier 1: scip-go | Tier 2: tree-sitter-go
│   │   └── infra_scanner.py         # Dockerfile, Compose, K8s, *.sh, *.tf/*.hcl, CI, config bindings, SQL, gateway routes
│   ├── units_hash.py                # Per-unit manifest/file hashing for incremental planning
│   ├── indexer.py                   # Two-tier indexing orchestration, incremental plans & fallback recording
│   ├── storage/
│   │   └── state.py                 # Snapshot hashes, symbol signatures, delta & section impact mapping
│   ├── graph.py                     # Deterministic graph.json builder
│   ├── enclosing.py                 # Innermost enclosing caller resolution shared by graph, callgraph & query
│   ├── serve.py                     # Optional read-only localhost viewer server with live overlay polling
│   ├── rules/                       # Built-in boundary & entrypoint rules (package data)
│   ├── rules/dataflow/              # Original taint sources/sanitizers/sinks per language (package data)
│   ├── dataflow/                    # Opengrep & Joern adapters, taint rule pack, SARIF/CPG normalisation
│   ├── dependencies.py              # docs/arch/dependencies.json package dependency catalog
│   ├── resources.py                 # Shared res:<kind>:<value> writer/reader discovery
│   ├── facts/                       # Tier 2 call/decorator/register extractor & tree-sitter queries
│   ├── synthetic.py                 # Synthetic <module>/block symbols for unowned top-level code
│   ├── viewer/
│   │   ├── renderer.py              # Single-file v1 and v2 bundle HTML viewer renderer
│   │   ├── assets/                  # Offline HTML/CSS/JS viewer assets (package data)
│   │   │   ├── template.html
│   │   │   ├── viewer.css
│   │   │   ├── viewer.js
│   │   │   └── viewer_logic.js
│   │   └── dist/                    # Pre-built v2 viewer app assets (checked in, rebuilt by `make viewer`)
│   ├── callgraph.py                 # Shared forward/reverse call-graph builder & dispatch expansion
│   ├── query.py                     # Fast local query commands over index.db
│   ├── mcp/                         # Read-only local stdio MCP server & query handlers (core + flow_trace + audit + server.py) over index.db & graph.json
│   ├── reach.py                     # Reverse reachability from a target symbol back to entrypoints (query reach)
│   ├── agent_guide.py               # Parser-checked coding-agent cheat sheet renderer (agent-guide)
│   ├── known_symbols.py             # Known data-store & external-sink client symbol patterns
│   ├── runtime/
│   │   ├── otlp.py                  # OTLP JSON/JSONL, Jaeger envelope & protobuf span loader with allow-list redaction
│   │   ├── jaeger.py                # Read-only Jaeger `/api/v3/traces` client with URI credential redaction
│   │   ├── join.py                  # Ranked span joiner -> runtime-overlay.v1.json (node/edge metrics & traces)
│   │   └── _otlp/                   # Vendored opentelemetry-proto bindings (Apache-2.0, see its README)
│   ├── checks/
│   │   ├── arch.py                  # Deterministic architecture linter (§8.6)
│   │   ├── citations.py             # Citation parser, verifier, drift repair, impact mapper
│   │   ├── claims.py                # Cross-model claim planner & judge verdict gate (§8.5)
│   │   └── mermaid.py               # Static Mermaid validator & AUTO-DIAGRAM verifier
│   ├── humanize.py                  # Plain-language naming helpers & banned-jargon lint
│   ├── planner.py                   # Bounded worker packet generator
│   ├── describe.py                  # Description packet planner, validator & staleness tracker (§8.4)
│   ├── assembler.py                 # Deterministic section merger & diagram injector
│   ├── skeletons/
│   │   ├── DESIGN.md                # Design-doc skeleton: SECTION markers & AUTO-DIAGRAM slots
│   │   └── USER_GUIDE.md            # User-guide skeleton: SECTION markers
├── skills/
│   ├── arch-indexer/
│   │   ├── SKILL.md                 # Thin Firstmate orchestrator skill (copied/installed into Firstmate)
│   │   └── judge-rubric.md          # M3(a) repo-reading judge rubric (§8.5), linked from Step 3d of SKILL.md
│   └── arch-indexer-coding/
│       └── SKILL.md                 # Coding-agent skill: the `agent-guide` body with YAML front matter
├── viewer-app/                      # v2 viewer frontend (Vite + React) that builds src/arch_indexer/viewer/dist/ via `make viewer`
│   ├── fixtures/                    # Committed graph fixtures and their generator
│   ├── src/                         # App shell: drill-down views, ELKjs layout worker, state store, UI panels
│   └── test/                        # Vitest component tests (run by `make viewer` and the CI viewer job)
└── tests/
    ├── fixtures/                    # Minimal Python, TS, Java/Maven, Java/Gradle, Go, Infra fixture repos
    ├── test_indexing.py
    ├── test_delta.py
    ├── test_graph_and_mermaid.py
    ├── test_query.py
    ├── test_citations.py
    ├── test_planner.py
    ├── test_assembler.py
    ├── test_describe_check.py
    ├── test_humanize.py
    ├── test_secret_masking.py
    ├── test_claims_gate.py
    └── test_mermaid_parts.py
```
`src/arch_indexer/core/` is the shared leaf layer that keeps the package free of import cycles: no `core` module imports another package module except the two stdlib-only leaf modules `arch_indexer.viewer.renderer` (`bundle`, `masking`) and `arch_indexer.enclosing` (`boundaries`, `http_wrappers`, `receiver_types`), and the other non-`core` names it mentions are `importlib.resources` package-data lookups (`toolchain.toml`, `arch_indexer.rules`, `arch_indexer.viewer.dist`). Every module that moved there keeps a few-line back-compat shim at its former top-level path (`config.py`, `toolchain.py`, `store.py`, `bundle.py`, `parts.py`, and so on) that re-registers the `core` module in `sys.modules`, so `import arch_indexer.toolchain` still resolves to `arch_indexer.core.toolchain`; new code imports from `arch_indexer.core.*`. Functions extracted out of a module that stays top-level are re-exported there instead (`graph.py` re-exports the boundary helpers it now imports from `arch_indexer.core.boundaries`), so existing call sites keep working. `arch_indexer/scip.py` is the same kind of shim for `arch_indexer/plugins/scip.py`.

### 2.2 External Tool-Local Cache Layout
Default root: `${XDG_CACHE_HOME:-~/.cache}/arch-indexer` (overridable via `ARCH_INDEXER_CACHE` or `--cache-dir`).

```text
~/.cache/arch-indexer/
├── tools/                           # Pinned indexers & isolated node/jar/go installations
│   ├── node/                        # Local npm prefix for scip-python & scip-typescript
│   ├── java/                        # scip-java launcher/JAR cache
│   ├── go/                          # scip-go binary cache
│   ├── dataflow/                    # Optional Opengrep & Joern installs and Joern archives (--with)
│   └── manifest.lock.json           # Installed versions & verified hashes
└── repos/
    └── <sha256(realpath(repo))[:16]>/
        ├── index.db                 # SQLite symbol, reference, file & tier database
        ├── state.json               # Previous run file hashes, symbol signatures, section map & diagram hashes
        ├── master-index.json        # Compact summary for agents
        ├── index-delta.json         # Added/modified/deleted files & symbols
        ├── impacted-sections.json   # Doc sections invalidated by the current delta
        ├── work-plan.json           # Bounded worker packets
        ├── describe-plan.json       # Bounded description packets (§8.4)
        ├── claims-plan.json         # Claim verification packets (§8.5)
        └── scip-tmp/                # Ephemeral per-unit .scip files (cleaned after ingest)
```

### 2.3 Committed Artifacts in the Target Repository
Only human-facing docs and viewer outputs are written to `<target_repo>/docs/`:
```text
<target_repo>/docs/
├── DESIGN.md                        # Technical Design Document
├── USER_GUIDE.md                    # Role-based User Guide
├── graph.json                       # Deterministic control/data flow graph
├── arch/
│   ├── overview.json                # v2 summary payload embedded in flow-viewer.html (§6.3)
│   ├── chunks/
│   │   ├── <part-slug>.js           # JSONP detail chunk for one part (§6.3.1)
│   │   ├── search.js                # JSONP search index, loaded on first search
│   │   └── index.json               # part_id -> {file, sha256, bytes}
│   ├── vendor/
│   │   ├── elk-worker.min.js        # Unmodified ELKjs 0.12.2 worker, loaded by the viewer
│   │   └── elkjs-EPL-2.0.txt        # Its licence text
│   ├── descriptions.json            # Plain-language descriptions for parts, groups, boundaries and flows (§8.4)
│   ├── descriptions.js              # Its JSONP twin: `null` until `describe check` passes; `verify-claims gate` rewrites it after recording verdicts
│   ├── runtime-overlay.v1.json      # Joined runtime metrics & sampled traces (§6.3); only `trace ingest` writes it
│   ├── runtime-overlay.v1.js        # window.__ARCH_RUNTIME__ sidecar (null stub until the overlay JSON exists)
│   ├── dataflow.v1.json             # Deep dataflow edges written by `arch-indexer dataflow` (§7.1)
│   ├── dataflow.v1.js               # Its JSONP twin; null stub until that command runs
│   └── dependencies.json            # Deterministic package dependency catalog (§6.4)
└── flow-viewer.html                 # Offline single-file interactive viewer (no server/network)
```
Volatile files (`index.db`, `*.scip`, `index-delta.json`, `docs/.drafts/`, `docs/arch/.describe-drafts/`) are never committed.

---

## 3. Dynamic Toolchain Manager

### 3.1 Language Detection
`arch-indexer` scans the target repo (respecting `.gitignore` and excluding `node_modules/`, `.venv/`, `target/`, `build/`, `.gradle/`, `dist/`, `.git/`, plus the test fixture trees of §6.1 unless `--include-tests` was passed, and the `e2e/` and `[scope]` exclusions of §6.1) to detect active plugins:
- **Python**: `*.py`, `pyproject.toml`, `requirements*.txt`, `setup.py`
- **TypeScript / JavaScript**: `tsconfig*.json`, `package.json`, `*.ts`, `*.tsx`
- **Java (Maven / Gradle)**: `pom.xml`, `build.gradle`, `build.gradle.kts`, `settings.gradle`, `settings.gradle.kts`, `*.java`
- **Go**: `go.mod`, `*.go` (excluding `vendor/`)
- **Infra** (always active, pure Python): `Dockerfile*`, `*compose*.y*ml`, `*.sh`, `*.tf`, `*.hcl`, `.github/workflows/*.y*ml`, Kubernetes manifests (YAML with `apiVersion` and a `Deployment`/`StatefulSet`/`DaemonSet`/`Service` kind), Spring/env config bindings (`application*.yml`/`*.yaml`/`*.properties`, `.env.example`, `*.env.sample`), and SQL schema migrations: any `*.sql` file, plus `*.xml`/`*.yaml`/`*.yml`/`*.json` descriptors under a `flyway`/`liquibase` directory or under a `db`/`database`/`sql`/`schema` directory that also carries a `migration(s)`/`changelog(s)` segment (project manifests such as `pom.xml`, `package.json` and `tsconfig*.json` never count)

### 3.2 Pinned Tool Manifest (`toolchain.toml`)
All external tools and parsers are pinned to exact versions:

| Tool / Package | Pinned Version | Install Location | Purpose |
| :--- | :--- | :--- | :--- |
| `@sourcegraph/scip-python` | `0.6.8` | `<cache>/tools/node` | Tier 1 Python indexer |
| `@sourcegraph/scip-typescript` | `0.6.2` | `<cache>/tools/node` | Tier 1 TypeScript indexer |
| `scip-java` | `0.10.2` (coursier bootstrap of `com.sourcegraph:scip-java_2.13`) | `<cache>/tools/java` | Tier 1 Java (Maven/Gradle) indexer |
| `coursier` | `2.1.27` (launcher verified by SHA-256) | `<cache>/tools/java` | Bootstraps the `scip-java` launcher |
| `scip-go` | `0.2.10` (linux x64/aarch64 and macOS arm64 tarball, SHA-256 verified) | `<cache>/tools/go` | Tier 1 Go indexer |
| Eclipse Temurin JDK | `17.0.21.1+2` (linux x64 / aarch64, SHA-256 verified) | `<cache>/runtimes` | Portable Java runtime for `--fetch-runtime` when host `java` is missing or older than the minimum |
| Apache Maven | `3.9.16` (binary tarball, SHA-256 verified) | `<cache>/runtimes` | Portable Maven for `--fetch-runtime` when host `mvn` is missing or below the repo's declared Maven requirement |
| Gradle | `8.9` (binary zip, SHA-256 verified) | `<cache>/runtimes` | Portable Gradle for `--fetch-runtime` when host `gradle` and `./gradlew` are absent |
| `opengrep` | `2.1.0` (linux x64/aarch64 and macOS x64/arm64, SHA-256 verified) | `<cache>/tools/dataflow` | Optional deep taint engine, subprocess only (LGPL-2.1) |
| `joern` | `4.0.693` (linux x64/aarch64 and macOS x64/arm64 zip, SHA-256 verified; needs JDK >= 17) | `<cache>/tools/dataflow` | Opt-in CPG dataflow engine, subprocess only (Apache-2.0) |
| `protobuf` | `5.29.6` | `arch-indexer` venv | Parse `index.scip` binary directly (no `scip` CLI needed) |
| `tree-sitter` | `0.23.2` | `arch-indexer` venv | Tier 2 fallback parser runtime |
| `tree-sitter-python` | `0.23.6` | `arch-indexer` venv | Tier 2 Python grammar |
| `tree-sitter-typescript` | `0.23.2` | `arch-indexer` venv | Tier 2 TypeScript/TSX grammar |
| `tree-sitter-java` | `0.23.5` | `arch-indexer` venv | Tier 2 Java grammar |
| `tree-sitter-go` | `0.23.4` | `arch-indexer` venv | Tier 2 Go grammar |

### 3.3 Installation & Network Boundary
- `arch-indexer toolchain ensure --repo <path>` detects languages in `<path>` and installs only the missing pinned indexers into `<cache>/tools/`.
- `arch-indexer toolchain ensure --with opengrep|joern` (repeatable) installs the requested optional dataflow engine(s) into `<cache>/tools/dataflow/`, verifying each download's SHA-256; `--repo` becomes optional when `--with` is passed. Joern additionally requires JDK >= 17, which `--fetch-runtime` can supply from the portable runtime. `toolchain status` reports both engines in a separate optional-engines section rather than as missing Tier 1 indexers.
- `arch-indexer dataflow <path>` never downloads: it resolves an already installed engine and exits `4` when its engine (or, for Joern, a usable JDK) is absent (§7.2).
- `arch-indexer toolchain prime --repo <path>` runs the repository's resolved host or portable Maven online with `-B -DskipTests clean install` (plus repeatable `--maven-arg=<arg>`), or for a Gradle root runs `./gradlew` or the resolved host/portable Gradle online with `--no-daemon classes testClasses` (plus repeatable `--gradle-arg=<arg>`), so a later `index --offline` can resolve sibling modules and cached plugins/dependencies; it accepts `--fetch-runtime` and `--cache-dir`, uses a root `pom.xml` first, then a root Gradle build file, and otherwise primes each immediate subdirectory holding a `pom.xml` from that directory (in name order, skipping symlinks and build or vendor directories such as `node_modules`, `target` or `build`), stopping at the first failure; a root `pom.xml` is primed alone so its reactor modules are not built twice. It exits `1` when no such build file exists, no usable Java/build runtime is found, or a build fails.
- `arch-indexer index <path>` runs `toolchain ensure` automatically unless `--offline` is passed; `index --fetch-runtime` is forwarded to that automatic ensure. With `--offline`, missing tools do not trigger network access: if a required Tier 1 indexer or its runtime is missing, the plugin falls back to Tier 2 by default, or exits with code `4` when `--strict-tier1` is also passed. The only indexing-time network opt-ins are `--maven-online` (drops Maven's `-o`) and `--gradle-online` (drops Gradle's `--offline`).
- **Host runtimes**: verifies `python3 >= 3.11`, `node >= 18` (for TS/Python SCIP), host `java >= 17` + `mvn` / `gradle` (or `./gradlew`) (for Java SCIP), and host `go >= 1.21` (for Go SCIP). Host Maven is also validated against the repository: every `RequireMavenVersion` range in its `pom.xml` files is parsed (properties resolved). A host below that requirement counts as unusable and is reported by `toolchain status` (for example `repo requires [3.9.0,4.0.0)`); being below the pinned Maven version only adds a `toolchain status` note while the host stays usable. If host `java`/`mvn`/`gradle` (without `./gradlew`), or `go`, is absent or unusable and no pinned portable runtime has been fetched, that language falls back cleanly to Tier 2 tree-sitter (see Disagreements). `--fetch-runtime` downloads the pinned Temurin JDK into `<cache>/runtimes/` for Java repos where host `java` is missing or too old, the pinned Apache Maven when the repo contains a `pom.xml` and host `mvn` is missing or unusable (for example below the repo requirement), provided the pinned Maven satisfies the repo requirement when one is declared (otherwise Java stays on Tier 2), and the pinned Gradle when the repo contains Gradle build files without root `./gradlew` and host `gradle` is missing; it verifies each archive's SHA-256, extracts it with path-traversal checks, records it in the manifest lock, and uses it (via `JAVA_HOME`/`PATH` for that subprocess only) for `scip-java`. The flag governs downloads only: a runtime that was already downloaded and checksum-verified is reused on later `ensure` runs without the flag, and `ensure` prints one line naming each portable runtime it used (`downloaded` or `reused`). A failed runtime download exits non-zero after the independent Node tools have been installed and recorded.

---

## 4. Two-Tier Plugin Indexing & Memory Controls

### 4.1 Language Plugin Contract
Each language implements a uniform interface:
1. `detect(repo) -> list[IndexUnit]`: discovers logical units (e.g., Python top-level packages, each `tsconfig.json` project, each Maven `<module>` or Gradle subproject, each `go.mod` module).
2. `prepare_tier1(units, limits) -> None`: optional pre-pass run once before the plugin's first Tier 1 attempt, for work shared by all its units (Java's Maven reactor run and multi-project Gradle root builds); the base implementation does nothing.
3. `index_unit_tier1(unit, limits) -> IndexResult | FallbackSignal`: attempts precise SCIP indexing within memory/timeout limits, without installing project dependencies.
4. `index_unit_tier2(unit) -> IndexResult`: parses all unit files with `tree-sitter` to extract definitions (classes, methods, functions, interfaces, routes/annotations), imports, call expressions, and basic cross-file symbol resolution.

### 4.2 Per-Language Two-Tier Behavior
| Language | Partitioning / Chunking | Tier 1 (`scip`) | Tier 2 (`tree-sitter`) Fallback Trigger |
| :--- | :--- | :--- | :--- |
| **Python** | One unit per top-level package, never split by file count (`--chunk-files` is still accepted but no longer splits any unit) | `scip-python index` run in isolation; **no `pip install` of target deps**; unresolved third-party imports recorded in `unresolved_refs` | OOM, timeout, non-zero exit, or missing `node` |
| **TypeScript** | Per `tsconfig.json` workspace/package | `scip-typescript index --no-progress-bar` (uses existing `node_modules` if present, never runs `npm install`) | Missing `node_modules` causing fatal resolution failure, OOM, timeout, or invalid `tsconfig` |
| **Java / Maven** | Per Maven module (`pom.xml` reactor modules) | `scip-java index --build-tool=maven` run offline first (`-o` / existing `~/.m2`) so private artifacts never stall or break; `--maven-online` drops `-o` and repeatable `--maven-arg=<arg>` forwards extra Maven arguments; goals are `clean compile -DskipTests`, or `clean test-compile -DskipTests` with `--include-tests` (a module whose tests do not compile falls back as a whole); when the offline repository cannot resolve `maven-clean-plugin`, build outputs are removed and the run is retried once without `clean`; a multi-module reactor (`<modules>` in the root `pom.xml` or in one 1-level-nested `pom.xml` covering at least two modules) is auto-detected and scip-java runs once at that reactor root (`--no-maven-reactor` disables this; an explicit `--maven-reactor` without such a reactor prints a stderr note), accepting per module only what the output actually contains and otherwise falls back to the per-module run | Missing private Maven artifacts (per-module runs need sibling modules already installed: prime the local repository once with `arch-indexer toolchain prime`), `maven-clean-plugin` still unresolvable after the no-`clean` retry, build failure, missing/too-old JDK or Maven, OOM, or timeout |
| **Go** | Per `go.mod` module (fallback root unit for standalone `*.go` files, skipping `vendor/`) | `scip-go index --module-root .` run offline (`GOPROXY=off`, `GOSUMDB=off`, `--skip-tests` unless `--include-tests`) | Missing/too-old host `go`, missing `scip-go` binary, missing `go.mod`, build failure, or timeout |
| **Java / Gradle** | Per Gradle subproject (`build.gradle` / `build.gradle.kts` / `settings.gradle*` `include` modules) | `scip-java index --build-tool=gradle` run with `--no-daemon clean compileJava` (plus `compileTestJava` with `--include-tests`) and `--offline` by default; a subproject always runs from its Gradle root with project-qualified tasks (`:sub:clean :sub:compileJava`), so `./gradlew` is looked up in the same directory it is executed from; `--gradle-online` drops `--offline` and repeatable `--gradle-arg=<arg>` forwards extra Gradle arguments; multi-project builds sharing a `settings.gradle*` root run once at the root and split the output per subproject, falling back to per-subproject runs if the root run fails or omits a subproject | Unresolved offline Gradle artifacts (`gradle_unresolved_artifact`; prime once with `arch-indexer toolchain prime`), build failure, missing/too-old JDK or Gradle without `./gradlew`, OOM, or timeout |

Tier 1 is gated on the unit's build manifest. A unit with none — the fallback root unit of standalone Java, TypeScript or Go files that has no `pom.xml`/`build.gradle*`, `tsconfig*.json` or `go.mod` — is never handed to SCIP: it is indexed by Tier 2 immediately and recorded with `fallback_reason="no_manifest"`, so a manifest-less tree cannot report a spurious build failure.

### 4.3 Tier Recording & Unresolved References
Every indexed file row in `index.db` records:
- `tier`: `"scip"` or `"tree-sitter"`
- `fallback_reason`: `null` or short deterministic code (`"maven_unresolved_artifact"`, `"maven_clean_plugin_offline"`, `"gradle_unresolved_artifact"`, `"missing_node_modules"`, `"oom_limit"`, `"timeout"`, `"tool_unavailable"`, `"build_failure"`, `"partial_scip_coverage"`, `"no_manifest"`)

When a Tier 1 run covers only part of a unit, files for which SCIP emitted no document are indexed by Tier 2 in the same run and recorded with `tier="tree-sitter"` and `fallback_reason="partial_scip_coverage"`. Tier 1 SCIP `is_implementation` occurrences and the Tier 2 `inherits` facts are stored as `symbol_relations` rows (§4.5) for repository-store detection and polymorphic dispatch (§6.1).

Unresolved external symbols/imports are stored in the `unresolved_refs` table (§4.5) and surfaced in `master-index.json` and `graph.json` rather than aborting indexing. Tier 1 TypeScript also records an import statement that resolves outside the repository as an unresolved ref at the import line, with the module specifier as `raw_symbol`: scip-typescript emits no occurrence for a package absent from `node_modules`, so the import statement is the only evidence that the code depends on it. An import statement SCIP did resolve, including a bare specifier resolved through `tsconfig` `baseUrl`/`paths` to a repository file, is never recorded as external. The `index` summary and `master-index.json` summary split that total into `unresolved_external_refs` (third-party/JDK symbols, expected) and `unresolved_in_repo_refs` (a symbol or package the repository owns, which is an index defect). `total_unresolved_refs` stays the machine-readable total, so existing consumers keep working. The printed summary reports the same in-scope counts as `master-index.json` (test files, their symbols, references, entrypoints, infra artifacts and unresolved refs excluded unless `--include-tests` was passed) and labels how many test files were excluded, so the CI log cannot disagree with the artifacts.
Each indexing unit is also recorded in the `units` table (§4.5), whose `message` column holds the captured Tier 1 failure output (for Maven, its `[ERROR]` lines; for Gradle, its `* What went wrong:` block), whitespace-collapsed and truncated, so a silent all-Tier-2 fallback can be diagnosed. A unit row's `tier` is `tree-sitter` when every one of its files fell back, and its `fallback_reason` joins several distinct per-file reasons with commas. `index` prints its summary line followed by one tier line per unit and writes a loud warning when 100% of a unit's files fell back; `arch-indexer query [<repo>] units [--json]` exposes the same rows.

### 4.4 Memory & Timeout Controls (7 GB Host)
All external indexer subprocesses receive strict, configurable caps:
- `--node-max-heap-mb` (env `ARCH_INDEXER_NODE_HEAP_MB`): default **`2048`**, hard-warn if > 60% of host available RAM. Sets `NODE_OPTIONS="--max-old-space-size=<N>"`.
- `--jvm-max-heap-mb` (env `ARCH_INDEXER_JVM_HEAP_MB`): default **`2048`**. Sets `JAVA_TOOL_OPTIONS="-Xmx<N>m"`.
- When neither the flag nor the env var sets a heap, `index` caps the `2048` default to the detected host RAM: a host with at most 10 GB gets a `1024` MB budget, one with at most 32 GB a `1536` MB budget, and that budget is split across `--max-parallel-units` workers with a `512` MB floor per worker. An explicit flag or env value is used as given.
- `--unit-timeout-sec`: default **`300`** per index unit.
- `--max-parallel-units`: default **`1`** (sequential indexer processes to avoid stacking multiple 2 GB heaps on a 7 GB host). A value above `1` runs up to that many planned full units' Tier 1 indexing concurrently in threads, so each concurrent unit holds its own Node/JVM heap; raise it only within the host's RAM budget. The resulting rows are written serially in deterministic unit order (§4.6).

### 4.5 SQLite Schema (`index.db`)
Core tables:
- `meta(key PK, value)` (`schema_version`, `arch_indexer_version`, `created_at_commit`, `include_tests`, `phase_timings_json`, `peak_rss_mb`)
- `files(path PK, language, sha256, line_count, module, tier, fallback_reason, unit_id, ecosystem)` (`ecosystem` is the package ecosystem used to scope boundary rules and the dependency catalog)
- `symbols(id PK, fqname, name, kind, file_path, start_line, end_line, body_sha256, visibility, decorators_json, start_col, end_col, docstring)`
  - `visibility` and `decorators_json` are `NULL` when the tier that produced the row does not report them: SCIP carries neither, so a Tier 1 symbol with no matching Tier 2 symbol stores `NULL` rather than a guessed default. A JSON array such as `[]` means the tier recorded that the symbol has no decorators. `start_col`, `end_col` and `docstring` come from the Tier 2 parse; a SCIP row keeps the Tier 2 docstring and only takes span columns when the Tier 2 span lines agree.
- `references(id PK, symbol_fqname, file_path, line, col, ref_kind, ref_role)` (`call`, `import`, `type`, `read`, `write`)
  - `ref_role` records the Tree-sitter AST role of the occurrence (`RefRole` in `src/arch_indexer/core/ast_roles.py`, for example `method_call`, `constructor_call`, `type_ref`, `package_qualifier`, `struct_literal` or `decorator`) and is `NULL` when no role was classified, as for Tier 2 rows. `graph` (`src/arch_indexer/core/boundaries.py`) reads `ref_role` directly when populated and not `unknown` — requiring `method_call` to emit a boundary edge while other roles add evidence only — and falls back to `ref_kind` when `ref_role` is `NULL` or `unknown`. For other consumers, `ref_kind` remains the primary field: a Tier 1 reference derives it from an unambiguous role in `derive_ref_kind` (`src/arch_indexer/plugins/scip.py`) before the SCIP syntax heuristic runs, while a call signal (an `IdentifierFunction` or `IdentifierMacro` syntax kind, a `().` descriptor, a Tier 2 `call` fact, or a call site in the source line) still outranks `decorator`, so a reference with call evidence stays a `call` and the remaining decorator references become a `type`.
- `entrypoints(id PK, kind, name, method, route_or_trigger, file_path, line, symbol_fqname, auth_symbols_json, col, block_end_line, confidence, rule_id)`
  - Detects HTTP routes (FastAPI/Flask/Django, Express/NestJS/Next.js, Spring `@RequestMapping`/`@GetMapping`/JAX-RS, Go `net/http`/`gin`/`echo`/`chi`/`gorilla/mux`), CLI commands (`click`, `argparse` including `add_parser` subcommands, `typer`, `cobra`, `main`), manifest executables (root `pyproject.toml` `[project.scripts]`/`[tool.poetry.scripts]` and root `package.json` `bin`), Java process entrypoints (`main` in a `@SpringBootApplication` class, `CommandLineRunner`/`ApplicationRunner`), Go `package main` `func main()`, and gRPC service implementations (`*Grpc.*ImplBase`/`AsyncService` subclasses or `@GrpcService` classes, where only `@Override` handlers taking a `StreamObserver` count), workers/queues (Celery, BullMQ, Kafka/RabbitMQ/JMS listeners), Spring application events (`@EventListener`/`@TransactionalEventListener`), Java bean lifecycle callbacks (`@PostConstruct`/`@PreDestroy` methods, recorded as kind `event` with `route_or_trigger` `@PostConstruct` or `@PreDestroy`), FastAPI/Starlette lifecycle handlers (an identifier or attribute passed as `lifespan=` to the app constructor, `@app.on_event("startup"|"shutdown")` and `app.add_event_handler("startup"|"shutdown", handler)`, recorded as kind `event` with `route_or_trigger` `lifespan` or `on_event:<event>`), scheduled jobs, frontend API callers (`fetch`, `axios`), and SPA frontend roots: kind `spa_route` for a React Router `<Route>` whose `element`/`component` resolves to an in-repo component (`route_or_trigger` is its `path`, `/` for `index`) and for the default export of a Next.js `pages/` (excluding `api/` and `_app`/`_document`/`_error`/`_middleware`) or `app/**/page.*` file when the nearest `next.config.*` or `package.json` dependency marks the project as Next.js, and kind `ui_root` for each in-repo component passed to `createRoot(...).render`, `ReactDOM.render`/`hydrate` or `hydrateRoot` (wrapper `StrictMode`/`Fragment`/`Suspense` elements are skipped). A Spring mapping annotation's path (positional, `value` or `path`, first element of an array) may be a string literal, a `static final String` or interface `String` constant, or a `+` concatenation of these; constants resolve across the Java unit through the enclosing and outer classes, explicit imports, the same package and wildcard imports, and an expression that does not resolve yields no path. Data-driven entrypoint rules add HTTP entries discovered from server-scoped route literals and `job` entries from `ActionExecutor.execute` implementations, and HTTP entries from JDK `HttpServer.createContext("/route", handler)` calls (`builtin:jdk-httpserver-context`), recording the matched `rule_id` (`builtin:...` or `repo:...`). A `createContext` entry emits one row per standard HTTP verb that the handler (an inline lambda, or a handler method resolved from a reference) compares for equality against `getRequestMethod()` or `method`, and a single `ANY` row with a null `method` when no such comparison is found. A route literal is server-scoped when its file owns a server-listener call (for example `createServer` or `listen`), when its enclosing symbol is passed to one, or when its file is reachable through in-repo imports from such a file; test and frontend files are excluded (test paths use the wider TypeScript/JavaScript classification of §6.1), and a JavaScript regex comparison must be start-anchored (`^`) because `exec`/`test`/`match` otherwise match only a fragment of a URL. A manifest script or `bin` target is emitted only by the unit whose indexed files contain the resolved target (the declared module/function symbol, or the `bin` path after a `dist/`/`build/`/`out/` target is mapped back to its source file), so a multi-unit repository emits each one once; a target that resolves to no in-scope indexed file emits nothing. An `argparse` row names its enclosing function in `symbol_fqname` (null when the parser runs at module level or inside a `__main__` block) and records that function's definition line, or the `parse_args` call line when no enclosing function exists. A `click`/`typer` command takes its name from the decorator's string argument or `name=` keyword when present, otherwise from the decorated function's name. `col` distinguishes handlers packed onto one line, `block_end_line` bounds a `__main__` block, and `confidence` records the recognition confidence (defaulting to `exact` when unset).
- `infra_artifacts(id PK, kind, file_path, line, summary_json)` (Docker services/ports/base images, Compose and Kubernetes workload services, Compose volumes/ports, Spring/env config bindings with secret-like values masked, Terraform resources, shell entry scripts, SQL migrations: one `sql_migration`/`schema_migration` record per file plus one `table` and `extension` record at each declaration line, and `migration_descriptor` records for Liquibase-style changelogs, and `gateway_route` records whose `summary_json` carries `type`, `source_kind`, `prefix`, `strip_prefix`, `rewrite_regex`, `replacement`, `target_service` and `service_root`: `type: "context_path"` for a Spring `server.servlet.context-path`, `server.context-path` or `spring.webflux.base-path` in an `application*` YAML or properties file, scoped to the service root that owns it, and `type: "gateway_route"` for Spring Cloud Gateway `Path` routes with `StripPrefix`/`RewritePath` filters, Nginx `location` blocks with `proxy_pass` (and `rewrite`) in `*.conf`/`*.conf.template` files, Vite `server.proxy` entries and Next.js `rewrites` `source`/`destination` pairs; a `${VAR:default}` placeholder resolves to its default, and a regex Nginx `location` (`~`/`~*`) or a `RewritePath`-only route records the literal path before the first regex metacharacter as its `prefix`).
- `unresolved_refs(id PK, file_path, line, raw_symbol, language, ref_kind, ref_role)` (`ref_role` as in `references`)
- `units(unit_id PK, language, tier, files_count, fallback_reason, message, manifest_sha256, files_sha256, indexed_at_commit)` (per-unit tier, captured fallback message and incremental state; §4.6)
- `facts(id PK, kind, file_path, line, col, end_line, enclosing_fqname, name_text, name_fqname, receiver_text, args_json, extra_json)` (`call`, `decorator`, `register`, `compare`, `import`, `literal_const` and `inherits` facts from the shared Tier 2 extractor; arguments are classified as `literal`, `ref`, `inline_callable` or `other`).
- `symbol_relations(source_fqname, target_fqname, kind, file_path, line, tier)` (`implements`, `extends` and `overrides` relations from Tier 1 SCIP `is_implementation` occurrences or the Tier 2 inheritance facts).
- `resources(id, kind, value, role, symbol_fqname, file_path, line, rule_id)` (writer/reader evidence for one shared `res:<kind>:<value>` artifact, rebuilt after every graph build).
- `synthetic_symbols(fqname, kind, file_path, start_line, start_col, end_line, end_col)` (`module` and `block` symbols for top-level and `__main__` code; `graph` uses them, while `query`, `planner` and the delta snapshot keep reading `symbols` only).
- `dataflow_edges(id PK, tool, tool_version, rule_id, entry_id, source_fqname, source_file, source_line, sink_fqname, sink_file, sink_line, sink_boundary_id, path_json, payload_hint, sarif_fingerprint)` (deep-dataflow paths normalised from Opengrep SARIF or Joern output; `arch-indexer dataflow` is its only writer, and §7.1 owns the run scope).
- `call_edges(caller_fqname, callee_fqname, file_path, line, edge_kind)` (persisted resolved call edges populated after unit indexing so `query reach` reads them directly without recomputing enclosing-symbol lookups; `callgraph.py` falls back to `references` when empty; `edge_kind = 'dispatch'` rows record each in-repo interface call expanded to its implementations under the `[graph] dispatch_fanout_cap` (§6.1) for the MCP `refs` tool, while `reach` and `callgraph.py` skip them and recompute dispatch at query time; `index` empties `call_edges` and `symbol_roles` before changing unit data, so an interrupted run leaves them empty rather than stale).
- `symbol_roles(fqname PK, role, reason)` (deterministic `SymbolRole` classifications from `src/arch_indexer/core/symbol_roles.py`, populated after unit indexing and read by `graph.py` to tag `calls` edges).

### 4.6 Incremental & Parallel Unit Indexing
`index.db` is updated in place instead of rebuilt on every run; only `--force-full`, an incompatible schema major, or an `--include-tests` scope change clears it.

- **Per-unit state.** Each `units` row records `manifest_sha256` (toolchain pins, `arch-indexer` version, language and the unit's build manifests: `pom.xml`, `build.gradle*`, `settings.gradle*`, `gradle.properties`, `gradle/libs.versions.toml`, `gradle/wrapper/gradle-wrapper.properties`, `package.json`, `tsconfig*.json` and TypeScript lockfiles, `pyproject.toml`/`setup.cfg`/`requirements*.txt`, `go.mod`/`go.sum`/`go.work`, or the infra files themselves), `files_sha256` (the unit's sorted `path:sha256` pairs) and `indexed_at_commit`. Every `files` row records its owning `unit_id`.
- **Index scope.** Every run stores the `include_tests` scope it indexed under in `meta.include_tests`. Because entrypoint rows and the discovered file set depend on that scope, a run whose scope differs from the stored value clears `index.db` and rebuilds every unit instead of reusing rows written under the other scope.
- **Indexed commit.** Every completed run writes `meta.created_at_commit` from the repository HEAD after the units, graph artifacts and viewer are updated, including an incremental run that changes no unit; a run that aborts before that point records no new commit. The stored commit is what `query refs`/`reach` compare against for their staleness warning and what the `agent-guide` header prints (§7.1).
- **Phase timings.** Every completed run records the wall-clock seconds (rounded to microseconds) of its `discover`, `plan`, `tier1_scip`, `persist_and_rules`, `call_edges`, `graph` and `bundle` phases as a JSON object in `meta.phase_timings_json` and under `phase_timings` in `master-index.json`. The process peak resident set size in MiB is likewise recorded in `meta.peak_rss_mb` and as `peak_rss_mb` in `master-index.json`, and printed as a `Peak RSS: <N> MB` line after the summary, where the platform reports it. The values are diagnostic only and vary between runs.
- **Skip unchanged units.** When the manifest hash, the files hash and every per-file `sha256` match the stored unit, that unit is not parsed or indexed at all; its file, symbol and unit rows are reused untouched, so an unchanged tree rewrites no index row and `graph.json` stays identical at the same commit.
- **Re-index only what changed.** A changed unit gets a full re-index when its build manifest changed (dependency or toolchain changes can alter resolution), when its stored tier is Tier 1 (SCIP coverage is unit-wide), or when `--offline --strict-tier1` must re-check a unit that previously fell back with `tool_unavailable`. Otherwise only the changed files are re-parsed with Tier 2 while unchanged files keep their existing rows. Infra units are per-file, so their manifest hash alone never forces a whole-unit re-index (an `arch-indexer` version change still does).
- **Dependent units.** Re-indexing a unit also re-indexes previously indexed files in other units whose references point at a removed symbol, including a symbol of a file that left the index, or whose `unresolved_refs` match a newly added symbol; a changed or removed Python file that can mount routers re-indexes the HTTP entrypoints it can affect. This keeps an incremental `graph.json` byte-identical to a `--force-full` run on the same tree.
- **Deletions and moves.** A removed unit, a removed file and a file that moved to another unit are purged from every registered table before the new rows are inserted (§5.3).
- **Schema rebuild.** `meta.schema_version` (also mirrored in `PRAGMA user_version`) carries the schema major; a database without `meta` or with a different major is rebuilt from scratch, which re-indexes every unit and drops stale rows. That is not a delta first run: the delta is still computed against `state.json` (§5.2). A database with the same major is upgraded in place: the newer nullable columns (`files.ecosystem`, `unresolved_refs.ref_kind`, `references.ref_role`, `unresolved_refs.ref_role`) are added and the new tables are created without re-indexing.
- **Bounded parallelism.** `index --max-parallel-units N` runs up to `N` planned full units' Tier 1 indexing concurrently (default `1`; non-positive values are rejected). Each plugin keeps its tree-sitter parser per thread, and the resulting SQLite rows are written serially in deterministic unit order, so parallel and serial runs produce identical rows and `graph.json`. Tier 2 tree-sitter definition extraction and Tier 2 indexing of fallback and partially changed units also run in parallel, with up to `max(N, min(4, CPU count))` workers (forked processes on Linux, threads elsewhere), and their results are applied in the same deterministic unit order.

---

## 5. Delta Engine, First Run & Deleted-File Handling

### 5.1 Snapshot & Delta Calculation
On each `arch-indexer index <repo>` run:
1. Compute current `sha256` for all tracked source/infra files and a `content_sha256` per file that ignores line numbers, blank lines and trailing whitespace. For the tree-sitter-parsed languages, comments are masked out first (and, for Python, module-level docstrings); other files (for example Dockerfiles, shell scripts and CI workflows) keep their comment text. Record each extracted symbol's `body_sha256`, `visibility` and `decorators_json`.
2. Compare against `<cache>/repos/<id>/state.json`. The snapshot also records, per canonical document section, the sha256 of every `AUTO-DIAGRAM` block; §5.4 and §5.5 use those hashes to tell generated output from a worker edit.
3. Produce `index-delta.json` containing:
   - `is_first_run`: boolean
   - `added_files`, `modified_files`, `deleted_files`
   - `added_symbols`, `modified_symbols` (body, visibility or decorator signature changed), `moved_symbols` (unchanged signature, changed `start_line`), `deleted_symbols`

Unless `index --include-tests` was passed, test files (section 6.1) are excluded from every list in `index-delta.json` and from the module map that drives section impact mapping, so a test-only change routes no work to workers.

### 5.2 First Run (No Previous Index)
- Detected when `state.json` does not exist (or `--force-full` is passed).
- All indexed non-test files are recorded under `added_files` (test files stay indexed for queries; see section 6.1).
- Every existing section in `DESIGN.md` and `USER_GUIDE.md` is added to `impacted-sections.json`; a canonical document with no sections contributes its full canonical outline (section 8.1).
- Exits with code **`2`** (`DELTA_DETECTED`).

### 5.3 Deleted-File Handling
- Any path present in `state.json` but absent on disk is:
  1. Purged from `index.db` (`files`, `symbols`, `references`, `entrypoints`, `infra_artifacts`, `unresolved_refs`, `facts`, `synthetic_symbols`, `symbol_relations`, `resources`, `dataflow_edges`, `call_edges`, plus the owning `units` row when the whole unit is gone; `call_edges` and `symbol_roles` are refreshed after unit indexing) and omitted from `graph.json`.
  2. Listed under `deleted_files` (with its previously indexed symbols under `deleted_symbols`) in `index-delta.json`, unless it is a test file and `--include-tests` was not passed (section 6.1).
  3. Mapped via the citation index to every doc section that cited the deleted file or its symbols, adding those sections to `impacted-sections.json`.
- Any unupdated doc still citing a deleted file fails `arch-indexer check-citations`.

### 5.4 Zero-Token Line-Shift Repair & Diagram Refresh
If a run has **only** `moved_symbols` (no added/deleted files, no added/modified/deleted symbols, and every modified file contains a moved symbol with its `content_sha256` unchanged), `arch-indexer index --auto-relocate-citations` deterministically updates shifted line numbers in existing `docs/DESIGN.md` and `docs/USER_GUIDE.md` footnotes, re-verifies with `check-citations`, and updates `state.json`—consuming **0 LLM tokens**.
- **Footnotes citing a definition** are rewritten from the moved-symbol records: a footnote is updated when its `file:line` is covered by a move and its symbol matches a candidate at the new line.
- **Footnotes citing a call site, a constant or a config directive** are not covered by a moved-symbol record, yet they legitimately pass `check-citations` because the symbol appears literally on the cited line (§8.2). In a moved file, such a footnote is re-anchored to the new line of the one moved symbol covering its cited line when the symbol is literal there, and otherwise to the nearest line where the symbol still appears as a literal token within the drift window (`DEFAULT_DRIFT_WINDOW`, 100 lines). An unshifted citation resolves to itself and is left untouched; a symbol with no occurrence in the window, or with two equidistant occurrences (ambiguous), is not guessed at.
- **`AUTO-DIAGRAM` blocks** embed source line numbers in node ids, so a regenerated `docs/graph.json` can disagree with a document nothing edited. During `index --auto-relocate-citations` on a move-only delta, `index` regenerates in place every block whose current hash still equals the hash `state.json` recorded, as well as blocks the snapshot has no record of (for example diagrams injected by `assemble` after the last index). Regeneration replaces only the named slot: it never inserts, removes or reorders slots and ignores fenced example markers. A block edited since the last index (its hash no longer matches `state.json`) is left as authored and its section stays impacted (§5.5) for a worker to reconcile.
- **Rollback**: during a `--auto-relocate-citations` repair, relocated citations and regenerated diagrams are kept only when the following `check-citations` pass succeeds. On failure `index` restores the documents it touched and keeps the previous `state.json`, so the next run still sees the moves.

It exits **`0`** (`NO_CHANGES`) when no section remains impacted, **`2`** (`DELTA_DETECTED`) when a relocated document still has an impacted section (for example an edited `AUTO-DIAGRAM` block or a canonical document with no sections), and **`3`** (`VALIDATION_FAILED`) when citations still fail.

### 5.5 File-to-Section Impact Mapping (`impacted-sections.json`)
`arch-indexer` parses existing `docs/DESIGN.md` and `docs/USER_GUIDE.md` into section trees (`doc`, `section_id`, `heading`, cited `file:line` references). A section is marked impacted if:
- It cites any file in `deleted_files`, any file with modified or deleted symbols, or any file in `modified_files` not explained purely by moved symbols.
- It cites the module that has `added_files` or `added_symbols`, or a module in that module's own subtree (via the exact module-to-section mapping in `state.json`). Ancestor modules are not matched: an edit to `pkg.services.capacity` must not re-impact a section that only cites `pkg.services.http`, even though both share `pkg.services`.
- It does not yet exist: a canonical document with no sections contributes its full canonical outline, while on a later run a newly added module with no covering section is listed under `missing_sections` instead of `sections`.
- Its embedded `AUTO-DIAGRAM` content changed since the last index: a block whose current hash differs from the recorded hash (a worker edit) marks the section impacted, while blocks §5.4 regenerated from the new graph in this run do not, so a pure line shift schedules no avoidable workers.
- It has no body: a non-exempt section whose content is only headings, comments, fenced code or footnote definitions is impacted with `empty_section` on every run, so it stays impacted until prose is written. A section marked `:exempt` (including the packaged `References` blocks) is never required to have prose.

---

## 6. Deterministic Graph Export, Mermaid Generation & Static HTML Viewer

### 6.1 Graph JSON Schema (`docs/graph.json`)
Generated deterministically by `arch-indexer index` (zero LLM involvement):
```json
{
  "schema_version": "1.4",
  "repo_name": "string",
  "generated_at_commit": "git-sha-or-null",
  "include_tests": false,
  "tier_summary": {
    "scip_files": 120,
    "treesitter_files": 15,
    "total_files": 135,
    "excluded_test_files": 8
  },
  "modules": [
    {
      "id": "mod:auth",
      "name": "auth",
      "language": "python",
      "path": "src/auth",
      "file_count": 12,
      "tier": "scip",
      "tier_mix": { "scip": 11, "tree-sitter": 1 },
      "depends_on": ["mod:orders"]
    }
  ],
  "files": [
    {
      "path": "src/orders/routes.py",
      "module_id": "mod:orders",
      "language": "python",
      "tier": "scip",
      "loc": 120,
      "is_infra": false,
      "symbols": [{ "name": "create_order", "kind": "function", "line": 42 }]
    }
  ],
  "nodes": [
    {
      "id": "ep:POST:/api/orders",
      "kind": "entrypoint | service | frontend_caller | module_symbol | sidecar",
      "label": "POST /api/orders",
      "module_id": "mod:orders",
      "file": "src/orders/routes.py",
      "line": 42,
      "symbol": "create_order",
      "tier": "scip",
      "confidence": "exact",
      "metadata": { "auth": ["require_role"] }
    }
  ],
  "edges": [
    {
      "source": "ep:POST:/api/orders",
      "target": "sym:OrderService.create",
      "kind": "calls | http_request | reads | writes | publishes | depends_on | registers | boots | implements",
      "file": "src/orders/routes.py",
      "line": 49,
      "tier": "scip",
      "confidence": "exact"
    }
  ],
  "data_stores": [
    { "id": "ds:postgres", "kind": "sql | nosql | cache | queue | filesystem | vector_store", "rule_id": "builtin:postgres", "label": "PostgreSQL", "evidence": ["src/orders/models.py:15"] }
  ],
  "external_sinks": [
    { "id": "ext:stripe", "kind": "http_api | webhook | smtp | llm_api", "rule_id": "builtin:stripe", "label": "Stripe API", "evidence": ["src/billing/client.py:28"] }
  ],
  "unlinked_external_sinks": [
    { "id": "ext:openai", "kind": "llm_api", "rule_id": "builtin:openai", "label": "OpenAI LLM API", "evidence": ["ui/client.ts:1"] }
  ],
  "resources": [
    { "id": "res:path:faiss_index", "kind": "path", "value": "faiss_index", "writers": [{ "path": "src/indexer.py", "line": 42, "symbol": "src.indexer.build" }], "readers": [{ "path": "src/api.py", "line": 17, "symbol": "src.api.ask" }] }
  ],
  "sidecars": [
    { "id": "svc:embed", "name": "embed", "image": "ghcr.io/acme/embed:latest", "source": { "path": "compose.yaml", "line": 4 }, "bound_by": [{ "path": "src/main/resources/application.yml", "line": 3 }] }
  ],
  "unresolved_refs_count": 14
}
```
`nodes` holds entrypoints, frontend callers, services, synthetic `module_symbol` nodes and infra `sidecar` nodes; `files` lists every in-scope file with its module, language, tier, line count, infra flag and symbols, while modules, data stores, external sinks, shared resources and sidecars are separate top-level arrays. Each module also carries `depends_on`: the sorted ids of other modules its files reference through resolved in-repo imports, type references, reads, writes or calls. `edges` only connect callable symbols, so `depends_on` keeps import-only constants, types and config modules visible to module-level reachability and cycle checks. `service` nodes come from call, register and boundary edges, and `calls` edges only connect callable symbols (`function`, `method`, `class`, `interface`) and carry `metadata.target_role` (the callee's `SymbolRole` from `symbol_roles`, `other` when unclassified) and `metadata.signal` (`noise` when that role is `dto_record`, `exception` or `entity`, or when it is `config` and the callee is a field, property or non-mutating accessor rather than a constructor or a mutator such as `set*`, `register*` or `reload*`; otherwise `arch`), merged into any existing edge metadata such as dispatch expansion keys, so a call to a field, parameter or local variable creates no edge and no service node, except in a Java file where a `call` reference resolving to a record component symbol does create one, because a record accessor (`config.endpoint()`) is how that component is read. A `registers` edge records a callback passed as an argument (a direct in-repo function or method is `exact`; callback-named methods of a passed class are `heuristic` in Python and TypeScript), and a `boots` edge records an application start (`SpringApplication.run`, `uvicorn.run`, `NestFactory.create`) launching scheduled, event, queue or runner entries under its directory in the same build unit or, for a Java start, Java entries in any unit under its `scanBasePackages` (or under its own package when it declares none) (`heuristic`). Every node and edge carries a deterministic `confidence` (`exact`, `heuristic`, `ambiguous`, `config` or `runtime`); `ambiguous` marks one of several equally valid targets and `config` marks a Compose topology edge read from declarations rather than code, and consumers treat both as non-exact. Synthetic `<module>`/block symbols give top-level and `__main__` code a caller without entering `symbols`; a `<module>` symbol acts as a caller only in files that own a `main` or `cli` entry. A module's `tier` is its **majority** tier (ties resolve to `scip`), with `tier_mix` carrying the per-tier file counts, so one Tier 2 file cannot mislabel a mostly Tier 1 module. `tier_summary` is built from exactly the file set that produced `modules` and `nodes` (test files excluded unless `include_tests` is set): `total_files` equals the sum of module `file_count`s, and `excluded_test_files` reports the test rows that stay in `index.db` but are out of the architecture. Data stores and external sinks are detected deterministically from known ORM/DB/client symbols (SQLAlchemy, Prisma, TypeORM, JPA/Hibernate, JDBC, Redis, Kafka, RabbitMQ, S3, SQLite, `requests`/`httpx`/`fetch`/`axios`/`RestTemplate`/`WebClient`, LLM clients such as OpenAI, Anthropic, Ollama, LangChain/LangChain4j, Google GenAI and Hugging Face, and vector stores such as FAISS, Chroma, Qdrant, Pinecone, Weaviate, LanceDB and pgvector) plus infra artifacts, so each SQL table found in a migration contributes evidence to the single `sql`/`sql-schema` data store. An in-repo repository type that extends or implements an external data-store base (for example a JPA repository interface) is attached to that store, so calls to its methods (including inherited Spring Data `CrudRepository`/`JpaRepository` calls resolved through the exact receiver repository field, parameter, or local declared in Java) produce store edges instead of reads of the framework base; a SQL migration table declaring a `vector`/`halfvec`/`sparsevec` column or a JPA `@Column(columnDefinition = "...vector...")` annotation marks the matching entity as `vector_store`. Package rules compare the canonical package root of an import or callee (`src/arch_indexer/core/packages.py`), longest key first, so a rule only matches a boundary-delimited root segment or prefix and never a substring inside another symbol name. Boundary entries carry `rule_id` (`builtin:<key>`, the lexicographically smallest when several rules matched); a boundary found only through infra artifacts omits it. `llm_api` boundaries produce `http_request` edges, and `vector_store` boundaries produce `reads` or `writes` depending on whether the member/method tail of the matched token names a store-write call. Other data-store boundaries label a call `writes` when `arch_indexer.core.rule_engine.is_write_verb_name` recognizes the trailing method name as a write (`save`, `batchUpdate`, `findOneAndUpdate`, `getAndSet`, `softDelete`, Redis `hset`/`incr`) and `reads` otherwise; matching is per name token, so `findByIdAndDelFlag` and `batchSelectByStoreIds` stay reads, while the graph's `edge_kind_for_token` also labels a class token ending in `.Builder` whose preceding segment is a write verb (for example `Update.Builder`) as a write. For an `http_api` or `llm_api` boundary, a token whose leaf name ends in `Exception`, `Error` or `Throwable` contributes evidence but never emits a boundary edge. When a reference carries a classified `ref_role` (other than `unknown`), only `method_call` emits a boundary edge across all languages (constructors, struct literals, package qualifiers, type references, annotations, decorators, imports, field reads and assignment writes add evidence only); when `ref_role` is absent or `unknown` (Tier 2 or legacy rows), `type`/`import` references are evidence-only, Java/Go files additionally require `ref_kind == "call"`, and a Python reference with any non-`call` `ref_kind` (such as `read` or `write`) is evidence-only too. A reference inside a Java annotation (`@Query`, `@Column(name = ...)`, `@Param`) is a `type` reference to the annotation and a `read` of its elements, never a `call`. A rule's `match.exclude` lists package or member prefixes it never matches (for example Hibernate Validator, JPA `criteria`, `AuditingEntityListener`, and declarative SQLAlchemy schema builders — `Column`/`ForeignKey`/`Index`/`*Constraint`, `mapped_column`/`relationship`/`backref` and the column type constructors such as `String` or `Integer` — while keeping `MetaData.create_all`/`drop_all`/`reflect` and `Table.create`/`drop` live). A rule may list `request_calls` (`Owner.method` globs such as `HttpClient.send`, `RestTemplate.getFor*`, `httpx.get` or `Client.Do`). An in-repo Java method that passes one of its own parameters to such a call is a send wrapper, and so is a method forwarding a parameter into a wrapper, up to three wrapper methods deep; each in-repo Java `call` reference to a wrapper from another symbol emits a boundary edge for every distinct request target the wrapper reaches at the call site, so the method that builds a request owns each `http_request` edge (`OtdsRestClient.send(request, ...)` callers). When the matched rule lists `request_calls`, only those calls emit edges; builders, configuration and response handling on the same client add evidence only. A `call` fact in a Python or TypeScript/JavaScript file is also classified from the receiver's explicit in-file type binding — a parameter or variable type annotation, a `new`/constructor or client-factory assignment resolved through the file's imports, or a `with`/`as` binding, honouring lexical scope and rebinding — so `session.add(obj)` on an annotated `Session` parameter becomes SQLAlchemy evidence; the receiver-resolved token obeys the same `request_calls` and exception-suppression rules, and a target that already has evidence at that site is not added twice. Raw JDBC is anchored on `java.sql.DriverManager` and `java.sql.Connection` only, with `getConnection`, `prepareStatement`, `prepareCall` and `createStatement` as the request calls, so other members add evidence only and `ResultSet` or `Timestamp` value handling is not datastore evidence. Package keys compare case-insensitively, so a key may name a class. `external_sinks` holds only sinks with at least one incident edge in the final `edges` list; sinks with zero incident edges are published in the linter-only `unlinked_external_sinks` array (same record shape), which `check-arch` scans for evidence-only boundary usage such as imports and module-level calls while viewer, overview and diagram bundles ignore it. Every matched data store is kept in `data_stores` regardless of incident edges, including one backed only by infra artifacts such as `ds:sql-schema` or by evidence-only builder and configuration calls. Boundary edges (`target` prefixed with `ds:`, `ext:`, `svc:`, or `res:`) are deduplicated per `(source, target, kind)`: one edge is emitted with `file` and `line` set to the earliest site, `metadata.site_count` giving the total site count, and `metadata.sites` holding up to 5 `"path:line"` strings, earliest first by `(file, line)`. The exact rules live in `src/arch_indexer/rules/*.toml` (the client-symbol patterns in `src/arch_indexer/known_symbols.py` serve `query flow-trace`).

**Cross-component edges.** `implements` edges connect an in-repo class or interface to the in-repo base it implements, and a `calls` edge to an in-repo interface method also expands through its `implements`/`overrides` relations to the implementing methods; an expansion with more targets than `[graph] dispatch_fanout_cap` (default `5`) is dropped and counted rather than truncated, unless at least one target lives in a different build unit (`files.unit_id`, else `files.module`) than the interface: such an extension point always expands in full. A frontend API caller is linked to the backend HTTP entrypoint whose normalised route matches it (scheme, query string and `:id`/`{id}`/`<id>`/`${id}` parameters normalised), with a learned caller base prefix, a method check and a confidence of `exact` only for an identical route literal; a call path that carries several literal segments but shares only one of them with the route, with no wildcard on either side, is rejected, so `/actuator/health` never links to a bare `/health` route; a `${...}` path parameter (including optional-chaining and nullish forms such as `${item?.id}` or `${user?.id}`) normalises to one `*`, while a `${...}` suffix holding the query string is dropped so a conditional `?query` template still links; when all tied backend hits share the exact same normalized method and path (e.g., conditional controllers), each hit receives an `http_request` edge with `confidence: "ambiguous"` and `metadata.tie: "duplicate_route"`; any other tie (including wildcard-vs-literal ties) emits no edge. In-repo HTTP client wrappers (in-scope, non-tool-config JS/TS functions that forward a URL parameter in the URL argument position or top-level `url` config property to `fetch`/`axios`/`ky`/`got`/`superagent`/`ofetch` or a known npm `http_api` client, propagated up to three hops by resolved `name_fqname`, exact callee-token `call` references, or same-file JS/TS definitions) seed synthetic frontend callers only when the resolved argument is a URL-shaped literal or template. A method of an object literal assigned to a variable (`const api = { get: (url) => fetch(url), post(url, body) { return request(url, 'POST', body) } }`) is a wrapper too when it forwards one of its parameters as the URL to such a client directly or to an in-repo symbol wrapper (2 hops), taking the HTTP verb from a literal argument bound to the inner wrapper; a call `api.get('/api/x')` matches it by the object's file, resolved `name_fqname`, or an import of the object, including a default import under any local name through a TypeScript path alias (`import apiClient from '@/common/ApiClient'`) whose trailing module path segments (alias prefix and `.ts`/`.js` extension dropped, `index` optional) match the wrapper's file; when several wrapper objects match, the one sharing the longest directory prefix with the calling file wins, and a remaining tie or no shared directory matches none. A plain identifier URL argument resolves first through the nearest preceding `const`/`let`/`var` declaration of that name inside the enclosing function (shadowing a module-level constant; commented-out lines are ignored). A resolved URL without a leading `/` or scheme whose first segment is `api` or the first segment of a backend HTTP entrypoint route is treated as root-relative (`api/items` becomes `/api/items`). URL arguments otherwise resolve through module-level string constants of the same file or imported one hop from another in-repo file (matched by `name_fqname`), including constants composed from other constants by template literal, `+` concatenation, Python f-string or implicit string concatenation (`%` formatting is not evaluated), and through prefix-helper functions (``(p) => `/api/${p}/list` ``, expression or single-`return` body, with an optional literal suffix); an unresolved identifier inside a template or concatenation becomes a `{name}` placeholder. A direct `fetch` call resolves its URL argument and its options object through a call of a plain identifier taking exactly one argument (`fetch(apiUrl('/api/v1/x'), withCsrf({ method: 'POST' }))` records `POST /api/v1/x`), and a `fetch` whose URL argument still resolves to no literal records no frontend caller instead of a placeholder `fetch` route. A `context_path` record prefixes every HTTP route declared under its service root before matching. A frontend call that did not link exactly is retried through each `gateway_route` record: the call path is rewritten by the record's prefix strip, replacement or rewrite regex, weak matches are ignored, hits in a file under the record's `target_service` directory and same-length matches win, and the resulting `http_request` edges carry `confidence: "gateway"` and replace that call's heuristic edges; a tie across different routes emits no edge. `graph.json` and the call-graph queries, including `query reach`, apply the same gateway rewriting. A Spring `publishEvent(...)` call adds a `publishes` edge with `confidence: "heuristic"` from its enclosing method to each `@EventListener`/`@TransactionalEventListener` entrypoint whose event type matches the argument's resolved type, a `new Event(...)` expression, or the constructor assigned to a local variable. An async job submission (`submit`, `enqueue`, `dispatch`, `scheduleJob`, `submitJob`, `enqueueJob`, `dispatchJob`) whose first argument resolves to a job-ID string (a literal, a string constant, or the first constructor argument of an inline or local-variable `new Job(...)`) adds a `calls` edge with `confidence: "heuristic"` to every handler registered for that ID: the handler method (`execute`, `handle`, `run`, ...) of a class whose `JOB_ID`/`ACTION_ID`/`TASK_TYPE`-style constant or `*Executor`/`*Handler`/`*Worker` class name carries the ID, a method annotated `@Job`/`@JobHandler`/`@TaskHandler`/`@Worker("<id>")`, or the second argument of a `register`/`registerHandler`/`bind`/`subscribe(<id>, handler)` call.

**Shared resources and sidecars.** `resources` lists a `res:<kind>:<value>` artifact only when it has at least one writer and one reader across two distinct modules or entry roots, with writer/reader evidence (`path`, `line`, optional `symbol`) on both sides. A filesystem `path` value is a literal with no whitespace that is neither a URL, a `-`-prefixed flag nor an encoding or access-mode name (`utf8`, `base64`, `rb`, ...). A `table` value comes from a SQL literal: real write syntax (`INSERT`/`REPLACE INTO <table> (`, `UPDATE <table> SET`, `DELETE FROM <table> WHERE`, `MERGE INTO <table> USING`) is trusted anywhere, a bare or aliased write only inside a SQL exec call (`execute`, `executemany`, `executescript`, ...), and a `FROM` read needs SQL context (`SELECT ... FROM` or an `UPDATE ... SET ... FROM`) plus either a SQL exec call or a clause such as `WHERE`/`JOIN`/`GROUP BY`; a table name that is a stopword is skipped outside a `sql` boundary call. Compose/Kubernetes services whose image is not itself a data store become `sidecar` nodes (`svc:*`) with `http_request` edges from the code that binds them, except services the repository owns itself: one whose `build:` context resolves inside the repository (relative to its Compose file), and one whose service name, `container_name` or image basename (tag/digest stripped, and empty when it still contains a `${...}` expression) matches a non-root part name (derived or from a `[parts."<name>"]` override) or a stable project name — Compose `name:`, `package.json` `name` with the npm scope dropped, or `[project] name` in `pyproject.toml` — or, for the service name and image basename only, starts with `<project>-` (a `container_name` must match exactly, so a `<project>-redis` container stays a sidecar). A service that declares a non-local build stays a sidecar only when code binds its host. Unbound services with no `http_request` edge and no `bound_by` site are omitted from `nodes` and `sidecars`. The `sidecars` array keeps each service's `image`, source site and every site that binds it. A host binds through a config key (`@Value`, environment reference, resolved `@ConfigurationProperties` field), a URL literal passed as a call argument and scoped to its enclosing symbol, or a module- or class-level `literal_const` or environment assignment; comments, logger calls, header setters and string predicates (`startsWith`/`endsWith`/`contains`/`equals*`) never bind. A config value's `${VAR:-default}` or `${VAR:default}` placeholder resolves to its default, a config key with a URL-named segment or camel-case suffix (`url`/`uri`/`host`/`addr`/`address`/`endpoint`, singular or plural) is recorded even when its value has no host, and a config key whose value references `${VAR...}` also binds every host that `VAR` itself binds as a key (a Compose `environment:` entry or an env config file); when a key has several bindings, default-profile and then non-local hosts win. A non-data-store Compose service's `depends_on` entries and any Compose service's `environment:` URLs naming another Compose service add `depends_on` and `http_request` edges with `confidence: "config"` from the Compose file (`file:<path>`) to that service's sidecar or data store, adding the Compose site to its `bound_by` or evidence; self-references are skipped. A sidecar service whose `depends_on` names another service of the same Compose file also gets a `depends_on` edge from that Compose file, so it stays in the graph. A Compose service's `environment:` value holding a data-store URL (`jdbc:postgresql|postgres|mysql|mariadb|oracle|sqlserver://`, `postgres(ql)://`, `redis://`, `mongodb://`) adds the matching `sql`, `cache` or `nosql` data store and a `depends_on` edge with `confidence: "config"` from the Compose file to it. A non-Compose config file whose binding host, or the host its `${VAR}` reference binds, names a sidecar adds one `depends_on` edge with `confidence: "config"` from that file (`file:<path>`) to the sidecar, recording the site in `bound_by` when the sidecar has none. A module/class-level binding is never file-wide: it attributes a host only in a single-client file (at most one function or method, or every one of them inside the file's one top-level class), at a binding site inside the symbol's own span, or to a symbol whose body references the bound URL literal, dotted config key or bound identifier (the name assigned to an `@Value`-annotated field or parameter, or the left-hand side of an environment assignment such as `SVC = os.environ["SVC_URL"]` or `export const API: string = process.env.API_URL`), so one module-level constant cannot attribute a sibling function's HTTP calls. A sidecar `http_request` edge is attributed to the binding symbol when it is a method or function, otherwise to the file's first method or function, falling back to the enclosing class. Outbound HTTP calls whose symbol or file binds a non-local host become `ext:host:<host>` sinks. A remaining `ext:http` call is then wired one hop through configuration: an `@Value("${key}")` field or environment reference used by the calling symbol (or anywhere in a single-client file), or a `@ConfigurationProperties` bean (a class or Java record) the calling class references, through a bound key under the bean's prefix whose property the bean class declares; when several bean properties match, the one whose name appears in the method body wins, and secret-named keys without a host never match. A Java/Kotlin `@Bean` factory method that reads an `@Value("${key}")` key or references a `@ConfigurationProperties` bean passes those bindings to the in-repo class it returns with `return new <Class>(...)` (resolved through the file's package and imports), so calls made inside that class are wired through the same keys. A key that resolves to a sidecar host adds an `http_request` edge to that `svc:*` node with `confidence: "config"`, and any other matched key retargets the call to an `ext:cfg:<key>` sink with `confidence: "config"`. The generic `ext:http` sink is dropped when every candidate was retargeted, and a frontend `api_call` whose recorded route is not an absolute `http(s)://host` URL emits no `ext:http` sink at all (it stays a frontend caller); neither does the underlying client call inside a detected in-repo HTTP wrapper (function or object-literal method), whose call sites become frontend callers instead. A Compose service whose `build:` context resolves inside the repository and contains HTTP entrypoints is linked to those entrypoints directly, with `http_request` edges carrying `confidence: "config"`: from the Compose file for its enabled `healthcheck` (the entrypoint matching the probed URL path, else its GET health/ready/live/ping routes, else any such route, else its first entrypoint) and for another service's `environment:` URL naming it, and from the calling symbol for an `ext:host:<service>` call or an `ext:cfg:<key>` call whose key binds that service; such a call targets the entrypoints whose route appears in the calling symbol's body, else its non-health entrypoints, and its `ext:host:`/`ext:cfg:` sink is dropped once no call still targets it. Secret-like configuration values are never persisted.

**Rule overrides.** Boundary and entrypoint classification is data-driven. Built-in rules live in `src/arch_indexer/rules/boundaries.toml` and `src/arch_indexer/rules/entrypoints.toml` (package data); `index` merges `.arch-indexer.toml` overrides by `id` (a repository rule replaces a built-in with the same id, otherwise it is appended). The repository file accepts `[[rule]]` entries, a `[boundaries."<package>"]` shorthand, a `[graph] dispatch_fanout_cap` integer, a `[parts."<name>"] paths` glob list that claims modules for a named part (an explicit override wins over the derived parts, and a module joins the part matching most of its files), a `[viewer] editor_url` template, a `[describe] allow_jargon` string list that exempts repository vocabulary from the `describe check` jargon lint (§8.4), and `[arch.rules] forbid` rules (plus optional `[arch] ignore_dead_modules` / `ignore_orphan_entrypoints`) enforced by `check-arch` (§8.6), `[sidecars."<name>"]` / `[external_sinks."<name>"]` sink overrides, and the `[scope]` table of §6.1; `.arch-indexer.proposals.toml` is never loaded automatically. A sink override is either a string shorthand (`"<name>" = "<target>"`, which matches `<name>` as a config key, environment variable or host) or a table with matchers `config_key(s)`, `env_var(s)`, `host(s)`, `symbol(s)` and `file(s)` (at least one required; values match case-insensitively, `*`/`?`/`[...]` globs are honoured, and a plain `symbol` also matches symbols nested under it) plus an optional `label`. A `[sidecars]` entry targets `svc:<service>` (from `service`, a `svc:` `target`, a bare shorthand service name, or the entry name) and an `[external_sinks]` entry requires a `svc:<name>` or `ext:<name>` `target`; unknown keys, empty values, conflicting `service`/`target` or a missing matcher fail config load. Overrides are tried before the automatic configuration wiring, `[sidecars]` first and then `[external_sinks]`, each in entry-name order, and the first match wins: it retargets an `ext:http` or `ext:host:<host>` call to the declared `svc:*` node (created from `.arch-indexer.toml` when no Compose service exists) or sink (label from `label`, rule id `repo:override`) with `confidence: "config"`, and a key or variable named by an override binds even when its name is secret-like or lacks a URL hint. An `ext:host:*` sink left with no remaining call is dropped. Entrypoint rules are evaluated exactly once per `index` run: that stage deletes every `entrypoints` row carrying a `rule_id` before it evaluates the active rules, so a removed repository rule, or a route that no longer matches, leaves no stale rule-derived entrypoint behind, while detector-found entrypoints (no `rule_id`) keep the incremental file lifecycle of §4.6. A malformed rule file or invalid rule value fails `index` (and `check-arch`) with exit `1` before the graph is exported.

**Module identity.** Modules come from real structure, not one fixed package level (`src/arch_indexer/core/module_identity.py`). A JVM file in a multi-module Maven reactor or Gradle project leads with its module directory (the directory owning `src/{main,test}/<lang>`) followed by its package below the reverse-domain prefix; JVM files outside any such module keep only their package path. Every other file leads with its package path, with source roots (`src`, `lib`, `app`, ...) and a Python container package shared by all Python files stripped. A module whose files exceed the planner's per-worker budget (§9.2) is split into its subpackages, recursively, so no module is larger than one worker can document; files that sit directly in a split package stay in a module named after it (`root` when no segment remains), and `module_id` stays `mod:<name>` with dots for subpackages. Overrides, strongest first: a `[modules.map]` entry in `.arch-indexer.toml` at the repository root (a repository-relative path prefix mapped to a module name; the longest matching prefix wins), then a fixed depth from `index --module-depth N` or `[modules] depth` in the same file. Derivation is a deterministic function of the file rows and these options; a malformed `.arch-indexer.toml` or a non-positive depth fails `index` with exit `1` before `index.db` is touched.

**Test code is not architecture.** Test files (a `test`/`tests`/`__tests__` directory, `test_*.py`, `*_test.py`, `conftest.py`, `*_test.go`, `*.test.*`/`*.spec.*` for TypeScript/JavaScript, `*Test.java`/`*Tests.java`/`*IT.java`, a `src/test/...` tree, or a `src/it/...` Maven Failsafe integration-test tree) stay in `index.db` so `query def`/`query refs` remain traceable, but by default they produce no modules, entrypoint nodes, diagram domains, `master-index.json` modules or totals, work packets or delta entries. Committed test fixture trees (`tests/fixtures/`, `test/fixtures/` and any `__fixtures__/` directory) are stricter: unless `--include-tests` is passed they are not indexed at all, so their code and manifests contribute no units, rows or dependency entries and can never trigger a SCIP build. Entrypoint discovery additionally treats `spec`/`specs` directories and `test_*`/`*_test.*` file names as test code for TypeScript/JavaScript, so a file that only those wider patterns match keeps its definitions and references but contributes no entrypoint unless `--include-tests` is passed. `index --include-tests` opts them back into every architecture output (`include_tests: true` in `graph.json` and `master-index.json`), and the graph-derived flag is then honoured by `plan`; `query entrypoints`, `query module-summary`, `query refs`, `query flow-trace` and `query reach` expose the same `--include-tests` opt-in.

**Repository scope.** Any end-to-end test directory (a path segment named `e2e` or starting with `e2e-` or `e2e_`, case-insensitive) is excluded by default, even with `--include-tests`: its files are not indexed and contribute no units, rows, entrypoints or graph, bundle, `master-index.json`, plan or delta entries. A `[scope]` table in `.arch-indexer.toml` adjusts this per repository: `exclude_globs` (string list) excludes further paths the same way, `exclude_scripts = true` excludes every file under a `scripts/` directory, and `include_globs` (string list) wins over every exclusion, including the default `e2e/` rule and the test-file filter. Globs are repository-relative POSIX paths: a pattern with no wildcard (`docs`, `tools/`) matches that directory and everything below it, `*`/`?`/`[...]` match within one path segment, and `**` matches zero or more segments (`**/scripts/**`, `packages/*/e2e/**`). A non-table `[scope]`, a non-string-list glob value or a non-boolean `exclude_scripts` fails config load with exit `1`.

### 6.2 Deterministic Mermaid Generation
`arch-indexer` generates Mermaid code directly from `graph.json`—LLM workers **never** write or edit Mermaid blocks. The generation mode follows the viewer bundle: when `docs/arch/overview.json` holds at least two derived parts (parts-first docs mode), the overview and flow diagrams are parts-first; otherwise they are module/domain-based.
- **Module or Parts Overview** (`module-overview`): in parts-first mode, `flowchart LR` of derived parts (child modules in each label) plus data stores, external sinks, sidecars and shared resources; otherwise `flowchart LR` of modules, data stores, and external sinks.
- **Per-Part or Per-Domain Flow Diagrams**: in parts-first mode one boundary-centred `flowchart TD` per part that has entrypoints (`flow-<part-slug>`), capped at the part's top 3 flows; otherwise one `flowchart TD` per entrypoint domain (`flow-<domain>`), tracing `Entrypoint -> Handler/Auth -> Service -> Data Store / External Sink`. Diagram ids are the exact `AUTO-DIAGRAM:<id>` slot ids (no `diagram:` prefix).
- **Readability budgets** (essential for ~1,000-file repos): fixed node and edge budgets of `35` nodes and `60` edges. When a flow diagram exceeds either budget, its service nodes are first collapsed to their module-level aggregates, except those of the dominant module (the module holding more than half of the visited services), which is kept so a flow never collapses into a single module stub with no edges. If the diagram is still over budget (or the module overview is over budget), it is deterministically truncated to the budget: entrypoints may take at most a third of the node budget, preferring those that call something, and the remaining nodes are filled breadth-first from those entrypoints (boundaries ranked ahead of services) so every kept node stays connected to a kept entrypoint. Either way it adds a note pointing to `docs/flow-viewer.html` for full interactive traversal, including how many entrypoints were summarized.
- Diagrams are inserted into `docs/DESIGN.md` inside immutable markers:
  ```markdown
  <!-- AUTO-DIAGRAM:module-overview:START -->
  ```mermaid
  flowchart LR
    ...
  ```
  <!-- AUTO-DIAGRAM:module-overview:END -->
  ```

### 6.3 Static Offline HTML Viewer (`docs/flow-viewer.html`)
`index` generates one **single self-contained HTML file** with inline CSS and JS (no external CDN, no web server, no network) from one of two renderers, selected by `--viewer` (default `v2`). Both open directly over `file://`.

**v2 (default, `--viewer v2`).** `arch_indexer.viewer.render_viewer_v2` inlines the pre-built React Flow + ELKjs app from `viewer/dist/` (rebuilt with `make viewer`), embeds `docs/arch/overview.json`, and references the sibling `docs/arch/` bundle rather than inlining it: one JSONP detail chunk per part under `chunks/`, `chunks/search.js` loaded on first search, and the unmodified `vendor/elk-worker.min.js`. ELK layout runs in a Blob worker on an HTTP-served page and falls back to an in-thread layout over `file://`, where a Blob worker cannot `importScripts` the vendored script. Every optional layer file is a written `null` JSONP stub until its producer exists (`descriptions.js`, `runtime-overlay.v1.js`, `dataflow.v1.js`), so the page opens from `file://` with zero console errors: `describe check` replaces the `descriptions.js` stub with the validated descriptions (§8.4) and `index` marks individual entries stale when a cited span changes, while `trace ingest` fills `runtime-overlay.v1.json` and its `.js` sidecar, `arch-indexer dataflow` fills `dataflow.v1.json` and its `.js` sidecar, and `index` rewrites a `.js` stub only when its JSON is absent. A described node shows its summary (dimmed with a `stale` badge when stale), the inspector shows its summary and details, and the flow banner shows the flow title and the current step's narration. Dropping an `overview.json` or a part chunk onto the viewer reloads that bundle (a new overview clears the chunk cache), and an unrecognised or malformed JSON file is reported in an inline banner rather than silently ignored. `index` writes the v1 viewer instead when the pre-built assets are missing.
- **Levels**: overview (parts, boundaries and the summary panel, whose `Flows:` chips show up to `4` `flow_index` entries picked round-robin across target boundary categories and labelled `entry -> target (steps)`) -> part (three `Used by` / `Inside` / `Uses` bands derived from the real ELK partition bounds) -> group (directory chips once a group holds more than `24` files) -> file (`22` symbols by degree, then `+N more`) -> symbol (call tree to depth 3 plus the flows through it). A view draws at most `300` nodes; the rest fold into one `+N` node whose items the inspector lists as jump links.
- **Layers and edges**: control (`calls`, `registers`, `boots`, `implements`), data (`reads`, `writes`, `publishes`, `dataflow`, plus `ds:`/`res:` boundaries) and integration (`http_request`, plus `ext:`/`svc:` boundaries) can each be switched off, and runtime joins once an overlay exists. One merged edge is drawn per node pair from the kinds its active layers leave visible, and the edge inspector reports the per-kind breakdown. An edge with `confidence: "ambiguous"` is drawn dotted with an `ambiguous` label and badged `ambiguous` in the inspector, and a merged edge is ambiguous when any edge it merges is. A boundary hides when its own layer is off and nothing active connects it. When `dataflow.v1.json` exists, the Data-Flow panel lists its paths and the inspector shows every step (`file:line`, enclosed fqname and `payload_hint`) as a citation opened through the same validated `[viewer] editor_url` template.
- **Inspector and navigation**: clicking a node or edge shows its `file:line`, kind, part/group, tier and `confidence`, its docstring, incoming and outgoing edges, its cross-part callees (non-boundary targets in another part, each with that part's name and the edge kinds), and the flows through it (ordered round-robin across target boundary categories), with `evidence[]` copyable as `path:line` and linked to an editor when `.arch-indexer.toml` sets `[viewer] editor_url` (a template with `{abs_path}`, `{file}` and `{line}`, where `{abs_path}` expands to the cited file's absolute filesystem path when the page is opened from `file://` under a `docs/` directory, inferred from the page URL, and otherwise to the same repository-relative path `{file}` uses; allowed URL schemes are `vscode:`, `vscode-insiders:`, `cursor:`, `idea:`, `jetbrains:`, `zed:`, `subl:`, `http:`, `https:`, and `file:`, validated at config load and before link rendering). Click selects, double-click or Enter drills down, Backspace or the breadcrumb goes up, `/` or Ctrl-K searches, and `#node=<id>` deep-links a node.
- **Flow walkthrough**: a banner with "step k of n", prev/next on the arrow keys, a `Follow step` toggle (on by default) that moves the selection with the walkthrough, non-path nodes dimmed, and the final partial step labelled with its `end_reason`.
- **Overlays**: `changed`/`new` badges from the bundle `delta`, and the Tier-2 banner shown while `tier_summary.tier2_modules` is non-empty ("N modules indexed at Tier 2: edges may be incomplete"). The banner collapses to a pill but never disappears, and its module chips are capped at `12` plus `+N more`.
- **Runtime overlay (optional)**: `trace ingest` (§7.1) joins OTLP or Jaeger spans onto `overview.json` and the part chunks and writes `docs/arch/runtime-overlay.v1.json` plus the `window.__ARCH_RUNTIME__` sidecar. Spans match at ranked tiers — `code` (source `file:line`, stable or deprecated `code.*` attributes, namespace/function, or an exception frame), `route` (normalised route), `peer` (`db.*`, messaging or `server.address`) and `service` (service name). The overlay records per-node `span_count`, `error_count`, nearest-rank `p50_ms`/`p95_ms`, best `match_tier`, top exceptions and capped error frames; per-edge metrics with `static: false` for runtime-only edges; up to `50` deterministically sampled traces; the `unmatched` span count with its top names; and a `node_to_part` map attributing each metric node id (module ids included) to the part that owns it, excluding part ids themselves. Each span's metrics are also recorded under the owning module (`mod:*`) and part (`part:*`) ids, so the Runtime layer can roll runtime-only nodes and edges up to a part. A run matching fewer than 10% of spans exits `3` without writing the overlay. The Runtime layer badges nodes by match tier and error count and heats them by p95 (slow at `>= 250 ms`), draws runtime-only edges as dashed drift, adds exception types and frames to the inspector, and replays a trace span by span in start-time order, stepping with the arrow keys and leaving replay on Backspace whenever no flow walkthrough is playing. The overlay is loaded from a file picker, the `.js` sidecar, or **Live poll**, which re-reads `arch/runtime-overlay.v1.json` every `5` seconds when the page is served over HTTP; every ingestion path (file picker, sidecar, drag-and-drop, poll) rejects a payload that is not a complete overlay instead of rendering it. A poll reads the server's `X-Arch-Overlay-Status` header, shows a `stale` badge and an inline error when that header says `stale`, and reports an HTTP failure (the `serve` `503` before a first Jaeger refresh) or an invalid payload instead of keeping the last overlay as current; **Clear** also stops polling. A refresh keeps the Runtime layer toggle as the user set it and drops the selected trace when the new overlay no longer contains it, clamping the span index. The optional `serve` command (§7.1) provides that read-only server.

**v1 (`--viewer v1`).** `arch_indexer.viewer.render_viewer` keeps the previous vanilla JS/SVG viewer:
- **Works directly over `file://`**: `arch-indexer` embeds the current `graph.json` payload inside a `<script id="arch-graph-data" type="application/json">` block *and* provides a "Load `graph.json`" file picker (`FileReader`) so users can also open any standalone `graph.json` without hitting browser `file://` CORS blocks.
- **Capabilities**:
  - **Hierarchical drill-down**: navigate system -> module -> file group (directory) -> file -> symbol/endpoint via breadcrumbs, with aggregated edges and node counts at each level. Directory groups are scoped per module (`dir:<module-id>:<path>`), so several modules that share a source directory each keep their own files, drill-down children and inspector edges. The graph's `files[]` array registers every in-scope file, so a module made only of interface, empty or infrastructure files still drills through its directory to file leaves.
  - Pan/zoom interactive directed graph (deterministic layered layout by kind: Frontend -> Entrypoints -> Services/Modules -> Data Stores / External Sinks).
  - **Filter by module** (multi-select sidebar), node kind, and indexing tier (`scip` vs `tree-sitter`), plus a client-side search over labels, symbols, files and IDs.
  - **Trace flow**: select any Entrypoint to highlight and isolate the transitive subgraph from that Entrypoint to all reachable Data Stores and External Sinks, showing the step-by-step call chain with `file:line` and auth guards. When no data store or sink is reachable the trace is partial rather than empty: it follows the deepest reachable call path (ties resolve to the smaller node id), caps it at 12 hops, and the final step states why it stopped (`no outgoing calls`, `depth cap reached`, or no store or sink detected after the last node).
  - **Inspector panel**: clicking any node or edge displays its `file:line`, symbol, indexing tier, and incoming/outgoing edges; an edge also reports its `confidence`, and `registers` and `boots` edge kinds get a short reason label.

#### 6.3.1 Viewer Bundle Format & Part Derivation (`docs/arch/`)
`arch_indexer.core.bundle.export_bundle` (`src/arch_indexer/core/bundle.py`) writes the summary-plus-detail bundle under `docs/arch/` and removes any stale files in `docs/arch/chunks/` not belonging to the current run (`chunks/index.json` mirrors `overview.json["chunks"]`).

- **`docs/arch/overview.json` (`schema_version`: `"2.0"`)**:
  - `schema_version` (`"2.0"`), `repo_name`, `generated_at_commit` (`string | null`), `include_tests` (`bool`), and optional `editor_url` (included only when `.arch-indexer.toml` sets `[viewer] editor_url`).
  - `tier_summary`: `graph.tier_summary` (`scip_files`, `treesitter_files`, `total_files`, `excluded_test_files`) plus `tier2_modules` (sorted non-`infra` `mod:*` IDs with `tier == "tree-sitter"` or `tier_mix["tree-sitter"] > 0`).
  - `parts[]`: sorted by `id`; each part has `id` (`part:<slug>`), `name`, `kind`, `root`, `group_ids` (sorted `mod:*` IDs), `counts` (`{ files, loc, entrypoints, symbols }`), and non-empty `evidence[]` (`{ file, line, source }`).
  - `groups[]`: sorted by `id`; one entry per graph module with `id` (`mod:<key>`), `name`, `part_id` (assigned part, falling back to the first part or `part:root`), `path`, `language`, `tier`, `tier_mix`, and `counts` (`{ files, loc, entrypoints, symbols }`).
  - `boundaries[]`: sorted by `id`; built from `graph.data_stores` (`boundary: "datastore"`), `graph.external_sinks` (`"sink"`), `graph.sidecars` (`"sidecar"`, `kind: "sidecar"`, `rule_id: "builtin:sidecar"`, `confidence: "heuristic"`), and `graph.resources` (`"resource"`, `rule_id: "builtin:resource-<kind>"`, `confidence: "exact"`). Each carries `id`, `boundary`, `kind`, `label`, `rule_id`, `confidence`, and `evidence[]` (sorted, deduplicated, capped at `20` items).
  - `edges[]`: group-level aggregation (`aggregate_edges(..., "group")`) over `graph.edges` plus synthesized `writes`/`reads` edges from `graph.resources`, sorted by `(source, target)` with self-edges dropped and `sym:*` endpoints rejected; each entry has `source`, `target` (`mod:*` or boundary ID), `kinds` (sorted `{ <kind>: <count> }`), and `evidence_sample[]` (up to `3` `{ file, line, source }` items, plus optional `col`, `end_line`, `rule_id`).
  - `flow_index[]`: ordered for boundary diversity: flows ending at a boundary or resource are taken from the `id`-sorted list round-robin across the categories `ds`, `ext`, `svc`, `res` (in that order), followed by every other flow in `id` order; one summary per deterministic flow (`id` as `flow:<entry_id>#<n>`, `entry_id`, `part_id`, `step_count`, `ends_at`, `end_reason` in `boundary | resource | no-outgoing-edges | depth-cap | no-boundary-detected`).
  - `delta`: `{ changed_files, new_files }` (sorted, deduplicated paths; empty lists when no delta is supplied).
  - `chunks`: map of `part_id -> { file, sha256, bytes }` computed over the exact UTF-8 bytes of each formatted chunk script.

- **Chunk & search JSONP files (`docs/arch/chunks/`)**:
  - **Naming**: parts are ordered by `id`, stripping the `part:` prefix to form `<slug>.js`; collisions append `-2`, `-3`, ... before `.js`.
  - **Wrapper & serialization**: each part chunk is a single-line script `window.__ARCH_CHUNK__(<part_id>, <payload>);\n` serialized with `safe_json_embed(..., compact=True)` (`sort_keys=True`, `separators=(",", ":")`, escaping `<`, `>`, `&`, U+2028, and U+2029 to `\uXXXX`).
  - **Chunk payload shape**: `{ schema_version: "2.0", part_id, files, nodes, edges, flows }`:
    - `files[]`: sorted by `path`, filtered to modules in `part_id` (`path`, `module_id`, `language`, `tier`, `loc`, `is_infra`, `symbols[]`; synthesized from `nodes` if `graph.files` is empty).
    - `nodes[]`: graph nodes mapped to `part_id` (`id`, `kind`, `label`, `module_id`, `file`, `line`, `symbol`, `tier`, `confidence`, non-empty `evidence[]`, optional `metadata`, and optional `docstring` from `index.db`).
    - `edges[]`: enriched edges (including synthesized resource `writes`/`reads` edges) partitioned by the source node's part (falling back to the source module's part) and sorted by `(source, target, kind, file, line)`, carrying `source`, `target`, `kind`, `file`, `line`, `tier`, `confidence`, non-empty `evidence[]` (a deduplicated boundary edge lists its `metadata.sites` plus its own `file:line`), and optional `metadata`.
    - `flows[]`: full flows for `part_id` (`id`, `entry_id`, `steps[]`, `ends_at`, `end_reason`), where each step is `{ node_id, edge_kind, file, line }` (`edge_kind: null` at step `0`). BFS from each `entrypoint` node stops at boundaries (`ds:`, `ext:`, `svc:`, `res:`), keeping up to `3` reached boundaries, chosen from the sorted list round-robin across the `ds`, `ext`, `svc`, `res` categories so one category cannot crowd out the others, or `1` partial flow to the deepest node (tie-broken by smaller node ID, capped at `12` hops).
  - **Search index (`chunks/search.js`)**: single-line script `window.__ARCH_SEARCH__(<entries>);\n` holding ID-sorted tuples `[id, label, kind, part_id]` (plus optional 5th `route` element from `node.metadata.route`) for every part (`kind: "part:<part.kind>"`), group (`"group"`), boundary (`boundary.boundary`, `part_id: ""`), file (`id: "file:<path>"`, `"file"`), and node.

- **Part derivation (`src/arch_indexer/core/parts.py`, `derive_parts`)**:
  - Returns `[]` when `modules` is empty; otherwise assigns every `mod:*` module to exactly one part deterministically.
  - Scans repo manifests (`Dockerfile`/`*.dockerfile`, `package.json` `workspaces`/boot scripts/UI deps, `pyproject.toml` scripts, `pom.xml` reactor `<modules>`, `build.gradle*` and `settings.gradle*` `include`, `Cargo.toml` bins, `go.mod` + `cmd/*`, `*.csproj` `Exe`), Compose/K8s `service` `build` contexts in `infra_artifacts`, and non-frontend entrypoints (`process`/`main`/`cli` as boot signals, `http`/`scheduled`/`event`/`queue` as service signals); root `.` is excluded as a deployable root when child manifests or `workspaces` exist.
  - Assigns modules in precedence order:
    1. `[parts."<name>"] paths` glob overrides in `.arch-indexer.toml` (plurality of a module's files wins; ties break alphabetically).
    2. Multi-module Maven or Gradle reactors owning `> 12` unassigned non-infra modules subdivide by immediate child directory under the reactor (collapsing one level deeper by the module name's first segment if only one subdirectory exists); subdirectories with entrypoints take the directory name while entry-less ones merge into `shared`.
    3. Remaining unassigned non-infra modules vote by majority matching deployable root (deepest containing root wins); a `.` root with `> 12` modules splits by top-level directory (`shared` for entry-less modules), otherwise modules join `basename(dir)` (or repo name / `app` for `.`).
    4. Fallbacks for remaining modules: `infra` modules -> `infra`; files all under `scripts`/`script`/`bin`/`tools` -> `scripts`; `.tsx`/`.jsx` UI modules without entrypoints under a top dir outside `src`/`lib`/`shared` -> that top dir; modules with entrypoints -> top dir (else `scripts` when `>= 2` unassigned CLI-only modules exist, else module name or `scripts`); remaining entry-less library modules -> `shared`.
  - Each part slugifies its bucket name into `part:<slug>` (lowercased `[a-z0-9-]+`, `-2`/`-3` suffix on collision), infers `kind` (`infra | scripts | ui | service | worker | library`), sets `root` to `commonpath` of non-`.` roots (else `.`), aggregates `counts`, and picks deterministic `evidence[]` (up to `3` entrypoints, else deployable manifest hint, else first file line `1`, else module path line `1`).

### 6.4 Dependency Catalog (`docs/arch/dependencies.json`)
`index` also writes a deterministic package dependency catalog next to the graph (`docs/arch/dependencies.json`, schema version `1.0`). It groups the union of import facts, unresolved references and build-manifest declarations (`pyproject.toml`, `requirements*.txt`, `package.json`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `gradle/libs.versions.toml`, `go.mod`) by `(ecosystem, package)` after canonicalising to the package root (a Go import path canonicalises to its three-segment module root with any `/vN` major-version suffix removed), and drops in-repo modules, including any Go package under a `go.mod` `module` path. Each package entry records its ecosystem (`pypi`, `npm`, `maven`, `go` or `unknown`), at most 20 `sites` (`path`, `line`) plus the untruncated `site_count`, the matched boundary `classification` (`rule_id`, `boundary`, `kind`, `label`, or `null`) and the rule `source` (`builtin`, `repo` or `none`). Packages are sorted by ecosystem and package and the file carries no timestamps, so repeated runs over an unchanged tree are byte-identical.

---

## 7. CLI Surface & Exit Codes

### 7.1 Commands
```bash
# 1. Toolchain management (network-capable; installs the pinned indexers)
arch-indexer toolchain ensure [--repo <path>] [--cache-dir <dir>] [--fetch-runtime] [--with opengrep|joern]...
arch-indexer toolchain prime --repo <path> [--cache-dir <dir>] [--fetch-runtime] [--maven-arg=<arg>]... [--gradle-arg=<arg>]...
arch-indexer toolchain status --repo <path>

# 2. Deterministic indexing, delta detection, graph, viewer & dependency export
arch-indexer index <repo> \
  [--offline] [--fetch-runtime] [--strict-tier1] [--strict-tier1-any] [--force-full] \
  [--node-max-heap-mb 2048] [--jvm-max-heap-mb 2048] \
  [--unit-timeout-sec 300] [--chunk-files 250] [--max-parallel-units 1] \
  [--docs-dir docs] [--auto-relocate-citations] [--include-tests] \
  [--module-depth N] [--viewer v2|v1] [--cache-dir <dir>] \
  [--maven-arg=<arg>]... [--maven-online] [--maven-reactor | --no-maven-reactor] \
  [--gradle-arg=<arg>]... [--gradle-online]

# 3. Local 0-overhead agent query CLI (reads <cache>/repos/<id>/index.db)
arch-indexer query [<repo>] def <symbol> [--json]
arch-indexer query [<repo>] refs <symbol> [--limit 100] [--kind <k>[,<k>...]] [--no-members] [--via-dispatch] [--include-tests] [--json]
arch-indexer query [<repo>] file-symbols <rel-path> [--json]
arch-indexer query [<repo>] units [--json]
arch-indexer query [<repo>] entrypoints [--module <mod>] [--limit 100] [--kind <k>[,<k>...]] [--grep <substr>] [--include-tests] [--json]
arch-indexer query [<repo>] module-summary <mod> [--section files|symbols|entrypoints|all] [--limit 100] [--include-tests] [--json]
arch-indexer query [<repo>] flow-trace <entrypoint-id> [--depth 6] [--include-tests] [--json]
arch-indexer query [<repo>] reach <symbol> [--max-depth 12] [--max-chains 20] [--kinds <k>[,<k>...]] [--include-tests] [--json]
```

`query` accepts an optional `<repo>` path: when the first token after `query` is a known action and no directory of that name exists in the current working directory, `<repo>` defaults to `.`. If `<repo>` has no `index.db`, `query` walks up parent directories to the nearest indexed ancestor and notes `Note: using index of <ancestor> (queried from <path>)` on stderr. When no ancestor is indexed, it consults `git -C <path> rev-parse --show-toplevel` so the missing-index error advises indexing from the repository root rather than a subdirectory (the requested path when git cannot resolve one). Path arguments (`file-symbols <rel-path>`) remain relative to the resolved repository root; when run from a subdirectory below that root, root-relative is tried first and cwd-relative paths are re-based automatically.

`index --strict-tier1-any` evaluates every unit before touching the store and exits `4` when any unit whose language has a Tier 1 indexer falls back, online or offline; `--offline --strict-tier1` remains the narrower tool/runtime-unavailable check.

`index --viewer v2` (the default) writes `docs/flow-viewer.html` from the pre-built `viewer/dist/` app and the `docs/arch/` bundle (§6.3), while `--viewer v1` writes the legacy single-file viewer; `v2` falls back to `v1` when the pre-built assets are absent.

`refs`, `flow-trace` and `reach` respect the same test scope as `entrypoints`: unless `--include-tests` is passed, a reference or call edge located in a test file is neither returned nor counted, and a test-file entrypoint cannot start a trace or chain.

`refs` and `reach` warn when the index no longer matches the checkout: when the repository HEAD differs from `meta.created_at_commit`, text mode writes `Warning: index is stale (indexed at <indexed-sha>, HEAD is <head-sha>); re-run arch-indexer index` to stderr and `--json` adds the same messages under a `warnings` array. The warning never changes the exit code, and it is skipped when the index recorded no commit or the queried path is not a git checkout.

`def` and `refs` resolve symbols through one shared case-sensitive resolver (`resolve_symbol`): `Owner#member` and `Owner::member` normalise to `Owner.member`, one trailing `(args)` parameter list is stripped (kept as `signature_hint`), and `path/to/File.ext:LINE` resolves to the innermost enclosing `function`/`method`/`class` symbol; name lookups then match exact `fqname`, exact `name`, then dotted suffix, and when no definition matches, `refs` falls back to fqnames present only in `references` (external or third-party symbols), so `refs` can resolve a symbol `def` cannot. On a miss both commands exit `1` with `Error: symbol not found: <input> (normalised: <form>)` and up to 5 `Did you mean:` candidates ranked by case-insensitive exact name, case-insensitive suffix, and edit distance `<= 2` on the last segment (`--json` writes `{"error": "symbol_not_found", "query", "normalised", "suggestions"}` to stdout and exits `1`). Every `refs` row carries `caller`, the fqname of the innermost enclosing caller symbol, or `null` (`path:line kind symbol_fqname <- caller`, using `<- ?` when `null`, and `"caller"` in `--json`). Caller candidates rank a `function`/`method` or synthetic `block` ahead of a `class` or named `variable` binding (such as a TypeScript class-field arrow or a Go package-level func var); within a rank the narrowest span wins, a non-synthetic symbol breaks exact-span ties, and the reference `col` separates definitions sharing a line, so a call inside a handler binding is attributed to that binding. `--kind` accepts comma-separated `call`, `read`, `write`, `type`, `import`, or `all` (default: every kind except `import`; `--json` echoes `"kinds"`). When a resolved symbol is a `class`/`interface` and `--kind` includes `call`, `call` references to its members (`<class_fq>.*`) are included and marked `[member: <name>]` (`"member"` in `--json`); `--no-members` disables this expansion. `--via-dispatch` also includes references to any method the symbol `overrides` or the same-named method of an `implements`/`extends` supertype (`symbol_relations`, without a fan-out cap), marked `[via: <fqname>]` (`"via"` in `--json`). When definition-first resolution finds `0` in-scope reference rows, `refs` falls back to reference keys Tier-2 stores as receiver text (`svc.submit`, `Svc().submit`), restricted to keys whose last segment matches the resolved symbol name; a qualified spelling keeps only keys whose receiver names the owner, or every matching key when that name is defined once in the index. Such results start with `# matched by name (receiver unresolved in Tier-2 index)` and `--json` adds `"match": "name"` to the result and to each such reference row. When `refs` resolves to more than one distinct `fqname`, text output prints (after any match line) `# <n> refs across <k> symbols ...` and orders rows by their reference key, while `--json` adds `"ambiguous": true` and `"symbols": [{"fqname", "count"}]` listing only the resolved definitions, each count including the name-matched rows attributed to it by receiver. When `refs` finds `0` in-scope references, it always prints `# 0 references to <fqname>` (comma-separated when the resolution spans several fqnames) and exits `0`; when the symbol overrides or implements another symbol via `symbol_relations` (`overrides`, or owner `implements`/`extends`) and `--via-dispatch` was not passed, it also prints one `# overrides <target> (<n> references) — query refs <target> to see callers` line per target and `--json` adds `"via": [{"fqname", "count", "relation"}]`.

`flow-trace` starts at the entrypoint's `symbols` definition; a `main`/CLI entry without one roots at its enclosing synthetic `<module>` or block, a route-literal entry roots at the synthetic block named by its `symbol_fqname`, and any other entry lacking a definition roots at the innermost enclosing caller symbol (the same ranking `refs` uses) before failing. It expands the same cross-component edges as `graph.json`: an in-repo interface call through its `implements`/`overrides` relations (bounded by the repository's `[graph] dispatch_fanout_cap` from `.arch-indexer.toml`, default `5`, except for cross-unit extension points as in §6.1; a missing, malformed or invalid config falls back to `5` instead of failing the query), `registers` callbacks, `boots` triggers (including a `boots` edge from a Python `main` entrypoint's `__main__` symbol to its file's synthetic `<module>` when that module makes top-level calls, also persisted in `call_edges`) and frontend-to-backend `http_request` links. Synthetic rows never appear in `query def` or `query file-symbols`.

`reach` resolves `<symbol>` through `resolve_symbol` (expanding class/interface/enum targets to their in-scope methods and seeding every method that a target method `overrides`) and runs a shortest-first, cycle-safe backward BFS bounded by `--max-depth` (default `12`). When `call_edges` is populated the BFS runs as indexed SQL lookups over `call_edges`, `symbol_relations` and `facts`, expanding only the visited frontier while producing the same `call`, `dispatch`, `registers`, `boots` and `http_request` edges and `dispatch_dropped` set as `CallGraph` (`arch_indexer.callgraph`); an index without persisted call edges falls back to walking the full `CallGraph.reverse`. Every visited node matching an in-scope entrypoint's `symbol_fqname` produces a chain (walking past hits so upstream callers of an event listener or triggered method are still found), optionally filtered by comma-separated `--kinds` and sorted deterministically by `(depth, kind, route_or_trigger, id)` under the `--max-chains` (default `20`) truncation contract (`count`, `returned`, `limit`, `truncated`, and `Warning: showing N of M chains; raise --max-chains to see more` on stderr). Each chain carries `entrypoint`, `edges` (ordered from entrypoint down to target), and `liveness: null`; `dead_ends` is `[]`, and `dispatch_dropped` reports every over-cap (`dispatch_dropped`) interface method encountered on the reverse frontier (or overridden by a non-entrypoint frontier node) with its implementation count. Text mode prints one line per chain (`[<kind> <METHOD> <route_or_trigger>] id=<id> <entrypoint_fqname> -> <Owner.method> (<file name>:<line>) -> ...`) followed by `# <n> entrypoints reach <target> (max depth <d>); <k> dispatch expansions dropped` and any `# dispatch dropped: ...` lines.

`entrypoints --module` and `module-summary` accept three spellings of a module: the canonical id `mod:<key>` and the bare key `<key>` that `docs/graph.json` and `master-index.json` emit (`work-plan.json` lists the bare key in `assigned_modules`), and the dotted package namespace (`pkg.mod`) for a specific package slice.

`dataflow` runs only after `index` and only over in-scope entrypoints and files (`query entrypoints` scope plus the repository's `[scope]` table, §6.1; test files are excluded unless a `[scope]` `include_globs` pattern matches them, with no `--include-tests` equivalent). It keeps flows that start at an entry handler and end at a data-store or external-sink boundary, persists them in `dataflow_edges`, and writes `docs/arch/dataflow.v1.json` plus its `dataflow.v1.js` JSONP twin; it never rewrites `graph.json`, `flow-viewer.html` or `chunks/*.js`, and `index` never runs it. Its rows follow the normal `index.db` lifecycle: `index` purges rows for changed or deleted source files with every other table (§5.3), and a full rebuild (`--force-full` or a schema-major change) recreates the table empty, while `docs/arch/dataflow.v1.json` is replaced only by `dataflow`. Opengrep is the default engine (`--no-interfile` limits it to intra-file taint); `--engine joern` is opt-in. Both engines are pinned in `toolchain.toml`, resolved from `<cache>/tools/dataflow/`, and run as isolated offline subprocesses, never linked or bundled. An unfiltered run that covers every entrypoint replaces every stored edge; when `--max-entries` (default `50`) trims it, only the retained entrypoints are refreshed in sorted entry-id order and the edges of entrypoints beyond the cap are kept. Repeatable `--entry` (also subject to the `--max-entries` cap) refreshes only the matching entrypoints and keeps every other entrypoint's stored edges. The sidecar's `tool`/`tool_version` are `mixed` when the stored rows disagree. A missing engine, or a Joern JDK below 17, exits `4` before any edge is written; a missing `index.db` exits `1`.

`entrypoints` rows expose two line numbers. `line` is the discovery line (the decorator, route registration, CLI block or `__main__` guard), while `symbol_line` is the indexed definition line of `symbol_fqname` in the row's own `file_path` (falling back to `line` when the symbol is not defined there); citations use `symbol_line` (§8.2). Text output appends `symbol_line=<n>` when it differs from `line`.

`entrypoints` and `module-summary` follow the same row-budget contract as `refs`. `entrypoints` caps output at `--limit` (default `100`), optionally filters by comma-separated `--kind` and case-insensitive `--grep` (matched against `route_or_trigger`, `name`, and `symbol_fqname`), emits the untruncated post-filter `count`, `returned`, `limit`, and `truncated` in `--json`, and prints `Warning: showing N of M entrypoints; raise --limit or filter with --kind/--grep` to stderr when truncated. `module-summary` returns a bounded summary by default (`counts`, `symbols_by_kind`, the first `20` entrypoints, and the `20` largest files by `line_count`, with no full `symbols` list); `--section files|symbols|entrypoints` returns that section capped at `--limit` (default `100`) with `count`/`returned`/`limit`/`truncated` and a stderr truncation warning, and `--section all` returns all three sections each capped at `--limit` (in `--json`: `counts`, a per-section `returned` map and one overall `truncated` flag).

```bash
# 4. Bounded worker planning
arch-indexer plan <repo> \
  [--by parts|modules] \
  [--max-lines-per-worker 15000] \
  [--max-symbols-per-worker 800] \
  [--max-sections-per-worker 3]

# 5. Deterministic assembly (merges worker drafts + injects diagrams + checks gates)
arch-indexer assemble <repo> --drafts-dir <dir> [--docs-dir docs] [--diagrams <json>] \
  [--remove-slice <packet_id>]...

# 6. Validation gates (check-arch is standalone; check-citations and check-mermaid also run from assemble)
arch-indexer check-citations <repo> [--docs-dir docs] [--file <path>] [--format json|text]
arch-indexer check-mermaid <repo> [--docs-dir docs] [--cache-dir <dir>] [--format json|text]
arch-indexer check-arch <repo> [--docs-dir docs] [--forbid "<src> -> <dst>"]... [--cache-dir <dir>] [--format json|text] [--fail-on all|rules|sccs|none] [--advisory] [--ai-audit]

# 7. Optional deep dataflow (offline; install the engine with `toolchain ensure --with`)
arch-indexer dataflow <repo> \
  [--engine opengrep|joern] [--entry <entrypoint-id>]... [--max-entries 50] \
  [--timeout-sec 600] [--no-interfile] [--jvm-max-heap-mb <mb>] \
  [--docs-dir docs] [--cache-dir <dir>]

# 8. Plain-language descriptions (§8.4)
arch-indexer describe plan <repo> [--top-flows 10] [--docs-dir docs] [--cache-dir <dir>] [--out <path>]
arch-indexer describe check <repo> [--input <descriptions.json>] [--docs-dir docs] [--format json|text]

# 9. Cross-model claim verification (§8.5)
arch-indexer verify-claims plan <repo> [--docs-dir docs] [--descriptions <path>] [--cache-dir <dir>] [--out <path>]
arch-indexer verify-claims gate <repo> --verdicts <jsonl> [--verdicts <jsonl>]... \
  --writer-model <id> [--judge-model <id>] [--writer-family <family>] \
  [--judge-family <family>] [--judges 1] [--max-partial 0.05] \
  [--plan <claims-plan.json>] [--descriptions <path>] [--docs-dir docs] \
  [--cache-dir <dir>] [--format json|text]

# 10. Live-production runtime overlay (offline span files or read-only Jaeger GET;
#    writes docs/arch/runtime-overlay.v1.{json,js})
arch-indexer trace ingest <repo> \
  (--otlp-file <path> | --collector-file <path> | --jaeger <url> --service <name>) \
  [--lookback 1h] [--limit 200] [--path-prefix-map SRC=DST]... [--docs-dir docs] [--cache-dir <dir>]

# 11. Optional read-only localhost server for live overlay polling (§6.3)
arch-indexer serve <repo> [--docs-dir docs] [--host 127.0.0.1] [--port 8765] \
  [--jaeger <url> --service <name>] [--lookback 1h] [--limit 200] \
  [--poll-interval 15] [--path-prefix-map SRC=DST]... [--cache-dir <dir>]

# 12. Coding-agent cheat sheet (deterministic, <= 40 lines, exit 0)
arch-indexer agent-guide [--repo <path>] [--cache-dir <dir>]

# 13. Optional local, read-only stdio MCP server (§1 design principles)
arch-indexer mcp [--repo <path>] [--docs-dir docs] [--cache-dir <dir>]
```

> [!NOTE] Amendment: `assemble --diagrams`, `assemble --remove-slice` and path resolution
> `assemble` accepts `--diagrams <json>`: a JSON object mapping `AUTO-DIAGRAM` slot id to Mermaid text. When `docs/graph.json` exists, `assemble` derives the diagrams itself with `arch_indexer.core.mermaid_gen.generate_diagrams` and rewrites every slot in `docs/DESIGN.md` to that graph's deterministic output: slots the graph does not produce are removed and missing `flow-<domain>` (or, in parts-first mode, `flow-<part-slug>`) slots are inserted in the section that owns them, so a freshly assembled document passes the `check-mermaid` AUTO-DIAGRAM gate. An explicit `--diagrams` mapping is applied first and the graph-derived diagrams then take precedence, so keys must match slot ids exactly (no alias spellings). Without `docs/graph.json`, slots are left untouched. `assemble` also accepts repeatable `--remove-slice <packet_id>`: it deletes the `SLICE` block of that packet from whichever canonical document holds it, so the planner can retire slices of removed or re-sharded packets; removals apply even when no drafts are present. Relative `--drafts-dir`, `--docs-dir` and `--diagrams` paths resolve against `<repo>` only, never the current working directory. `assemble` refuses (exit 1) a drafts directory outside `<repo>`, equal to `<repo>`, equal to the docs directory, or containing the docs directory. A missing in-repo drafts directory is created instead of rejected: with zero `*.md` drafts and no `--remove-slice`, `assemble` creates the directory, prints the draft-packet contract and the canonical section ids that still have no body text, and exits `0` without running the gates or writing documents. A missing `docs/DESIGN.md` or `docs/USER_GUIDE.md` is not a gate failure: both `check-citations` and `check-mermaid` consistently skip a missing canonical document, and `assemble` reports that skip once for both gates instead of printing one note per gate.

`trace ingest` auto-detects OTLP JSON vs protobuf for `--otlp-file` (by extension, otherwise by a leading `{`/`[`) and reads `--collector-file` as the OTel Collector file-exporter's JSON/JSONL output; `--jaeger` requires `--service` and reads `/api/v3/traces` read-only. `--lookback` accepts `<n>d`, `<n>h`, `<n>m` or `<n>s` (bare seconds also accepted; default `1h`) and `--limit` caps the Jaeger trace count (default `200`). Relative `--docs-dir` resolves against `<repo>`. When fewer than 10% of spans match (including an empty input), the command writes nothing and exits `3` after printing the top unmatched span names; otherwise it writes `docs/arch/runtime-overlay.v1.json` and `.js` and prints the match count.

`serve` serves the docs directory over HTTP with GET/HEAD only (POST, PUT, DELETE and PATCH return `405`), binds `127.0.0.1:8765` by default (`--port 0` picks a free port), and prints the bound `/flow-viewer.html` URL. Request paths are percent-decoded and normalised before the overlay-path and file checks, so `/./`, `//` and `sub/../` spellings of a live overlay serve the in-memory overlay instead of a stale file on disk; a path that escapes the docs directory returns `404` and a NUL byte returns `400`. `serve` opens `index.db` read-only (SQLite `mode=ro`), as does `trace ingest`, so a live refresh never writes the index. Runtime overlay responses carry `Cache-Control: no-store`. With `--jaeger` and `--service` it refreshes the overlay in memory every `--poll-interval` seconds (default `15`) without writing files, serves it at `arch/runtime-overlay.v1.{json,js}` with `X-Arch-Overlay-Status: fresh|stale`, and answers `503` until a first refresh succeeds.

`agent-guide` prints a deterministic <= 40-line coding-agent cheat sheet to stdout and exits `0`. Its header reports the tool version and, when `--repo` is passed, the indexed `meta.created_at_commit` and the in-scope `files` count (respecting the stored `meta.include_tests` scope), or states that no index exists and how to build it. Its recipes are generated from an internal table checked against the active CLI parser so unimplemented commands or flags are omitted, and the same body is shipped as `skills/arch-indexer-coding/SKILL.md` (both are kept identical, without the header, by `tests/test_agent_guide.py`).

Every command accepts a global `--config <path>` option, before or after the subcommand (the last occurrence wins), that replaces `<repo>/.arch-indexer.toml` as the repository configuration file for module identity, rule overrides and every other table described in §6.1; when it is absent, a non-empty `ARCH_INDEXER_CONFIG` environment variable does the same. The chosen file is used instead of, never merged with, the in-repository file, and a path that does not exist or is not a regular file exits `1` before the command runs.

`mcp` runs a stateless MCP server over stdio: it reads newline-delimited JSON-RPC 2.0 messages from stdin until EOF, writes one response line per request to stdout, and exits `0`. It answers `initialize`, `ping`, `tools/list` and `tools/call` for the read-only tools `def`, `refs`, `reach`, `blast_radius`, `flow_trace`, `architecture_violations` and `dead_routes`, which read the persisted `index.db` and `<docs-dir>/graph.json` of `--repo` (default: the current directory). It opens no network listener and makes no LLM calls. The `refs` tool takes `via_dispatch` (default `true`), which adds the `query refs --via-dispatch` supertype callers plus the persisted `dispatch` call sites of the symbol from `call_edges`; every returned reference carries `edge_kind` (`dispatch` for those rows, otherwise its `ref_kind`). The `flow_trace` tool takes `include_external` (default `false`); unless it is `true`, forward call edges to callees that are neither indexed symbols, entrypoint anchors nor boundary targets (`ds:`, `ext:`, `svc:`, `res:`, `sec:`, `obs:`), such as unresolved Python builtins, are dropped from the trace.

### 7.2 Exit Codes
All callers (CI pipelines, shell scripts, Firstmate orchestrators) must handle exit code `2` as a **non-error signal**:

| Code | Name | Meaning |
| :--- | :--- | :--- |
| `0` | `OK` / `NO_CHANGES` | Command succeeded. For `index`, means no documentation work is needed: the delta is empty and no section is impacted (docs are up to date; skip LLM workers), or a move-only delta was relocated by `--auto-relocate-citations` with no section left impacted. |
| `1` | `ERROR` | Runtime error, invalid CLI arguments, an unusable `--drafts-dir`/`--diagrams` path (outside the repository, the repository root, the docs directory or containing it), a `packet_id` declared by more than one draft, or unreadable repository. Also: `plan --by parts` or `describe plan` without `docs/arch/overview.json`, `check-arch` without `docs/graph.json` or with malformed `[arch]`/`--forbid` rules, `check-arch`/`check-mermaid` with a `--cache-dir` path that exists but is not a directory, `describe check` without its input file, a `--config`/`ARCH_INDEXER_CONFIG` path that does not exist or is not a file (§7.1), and a `verify-claims gate` whose writer or judge model name the family mapping cannot recognize without a matching `--writer-family`/`--judge-family` override, whose judge model comes from the writer model's family (§8.5), or whose verdicts/claims plan are missing or malformed. A missing in-repo drafts directory is created and zero drafts is a successful bootstrap (`assemble` exits `0`). |
| `2` | `DELTA_DETECTED` | For `index` only: changes detected, a canonical section is missing, or any section remains impacted (including an `AUTO-DIAGRAM` block edited since the last index while the source tree is unchanged, or a required section that still has no body). `index-delta.json` and `impacted-sections.json` are ready; proceed to `plan` and workers. |
| `3` | `VALIDATION_FAILED` | `check-citations`, `check-mermaid`, `check-arch`, `assemble`, `describe check`, `verify-claims gate`, or the `index --auto-relocate-citations` repair failed verification (broken/drifted citation, missing symbol, uncited technical section, empty required section reported by `check-citations` alone, invalid Mermaid syntax, an `AUTO-DIAGRAM` block that differs from `docs/graph.json` or a graph-generated diagram with no block, dependency cycles, dead/unreachable modules, orphan entrypoints, or forbidden-dependency rule violations selected by `--fail-on` per §8.6, a worker draft that violates the draft-file contract in §9.2, invalid or stale descriptions per §8.4, or a contradicted claim or over-threshold partial/bad-citation rate per §8.5), or `trace ingest` matched fewer than 10% of its spans (including none). |
| `4` | `TOOLCHAIN_MISSING` | `--offline` with `--strict-tier1` requested and a required Tier 1 indexer or its runtime is not available, or `--strict-tier1-any` requested and any unit whose language has a Tier 1 indexer fell back, online or offline, or `arch-indexer dataflow` cannot resolve its requested engine or a Joern-capable JDK (nothing is written in that case). For the `index` cases, the stored `index.db` is left untouched. |

`index` stdout always agrees with its exit code. Only the exit-`0` path prints `No changes: documentation is up to date`. When the source tree is unchanged but sections remain impacted (exit `2`), it prints `No source changes: <N> documentation section(s) still impacted`, where `<N>` counts impacted plus missing sections, then `Impacted sections: <n>` and/or `Missing sections: <n>` for the non-zero counts; it never prints the up-to-date message.

---

## 8. Document Format, Citations & Validation Gates

### 8.1 Two Canonical Documents
Prose must be direct, concise, and readable without inline file-path clutter. Every technical claim carries a footnote marker (`[^1]`, `[^2]`) resolved in a section or end-of-document **References** block.

1. **`docs/DESIGN.md` — Technical Design Document**
   - `## 1. Architecture Overview` (includes `AUTO-DIAGRAM:module-overview` + indexing coverage summary)
   - `## 2. Components & Modules` (per-module responsibilities, boundaries, dependencies, dead/unreachable modules)
   - `## 3. Control & Data Flows` (includes `AUTO-DIAGRAM:flow-*` diagrams + prose walkthroughs of major flows, pointing to `flow-viewer.html`)
   - `## 4. Data Model` (schemas, entities, persistence stores, migrations/lifecycle)
   - `## 5. Interfaces & Entry Points` (HTTP APIs, CLI commands, workers/queues, webhooks, frontend callers)
   - `## 6. Security` (authN/authZ enforcement, input validation, secrets handling, auditability—separating implemented controls from unverified areas)
   - `## 7. Deployment & Infrastructure` (Docker, Compose, Shell, SQL schema migrations, Terraform/HCL, CI/CD, runtime boundaries)
   - `## 8. Known Gaps & Limitations` (missing auth checks, scalability bottlenecks, unresolved external refs, Tier 2 fallback coverage notes)
   - `## References` (footnote definitions)

2. **`docs/USER_GUIDE.md` — User Guide**
   - `## 1. System Overview` (what the system does, with `[HUMAN INTENT NEEDED]` where business motivation is not derivable from code)
   - `## 2. User Roles & Permissions` (role-by-role capabilities matrix derived from auth/RBAC code)
   - `## 3. Role Workflows` (step-by-step guides per user role, with `[HUMAN INTENT NEEDED]` markers where product purpose/UX intent cannot be inferred from code)
   - `## References` (footnote definitions)

### 8.2 Citation Format & `check-citations`
Every footnote reference uses a strict machine-parseable format:
```markdown
[^12]: `src/orders/routes.py:42` — `create_order`
```
(For non-symbol infra/config lines, the symbol token may be a literal key/directive, e.g., `` `Dockerfile:14` — `EXPOSE 8000` ``.)

**`arch-indexer check-citations` algorithm**:
1. Parse every Markdown footnote reference in `docs/DESIGN.md` and `docs/USER_GUIDE.md` (a missing canonical document is skipped with a note, never a failure), and verify no dangling footnote markers (`[^n]` without definition), uncited technical sections or empty required sections exist. In `docs/DESIGN.md`, a `SECTION` block whose body carries prose but no footnote reference is reported as `UNCITED_SECTION`, unless its start marker carries the `:exempt` flag (marker syntax in §9.2). In both documents, a `SECTION` block without the `:exempt` flag whose content is only headings, comments, fenced code or footnote definitions is reported as `EMPTY_SECTION`.
2. For each `(file_path, line, symbol)`:
   - Verify `file_path` exists in `<repo>`.
   - Verify `1 <= line <= total_lines`.
   - Verify `symbol` matches either (a) a symbol in `index.db` spanning or starting at `line` (or `start_line == line`), or (b) the literal token `symbol` appears on `line` of `file_path` (for infra/config lines).

   **Citation line convention:** cite the symbol's definition line. `query [<repo>] entrypoints --json` reports it as `symbol_line`; the sibling `line` field is only the discovery line (decorator, route registration, CLI block or `__main__` guard) and is not a valid symbol citation unless it coincides with the definition or falls inside the symbol's span.
3. Report structured errors (`MISSING_FILE`, `LINE_OUT_OF_RANGE`, `SYMBOL_MISMATCH`, `SYMBOL_DRIFTED_TO:<new_line>`, `DANGLING_FOOTNOTE`, `DUPLICATE_FOOTNOTE`, `INVALID_FORMAT`, `UNCITED_SECTION`, `EMPTY_SECTION`) and exit **`3`** on any failure.

### 8.3 Lightweight Mermaid Validation (`check-mermaid`)
No headless browser or Chromium dependency. A missing canonical document is skipped with a note, never a failure, matching `check-citations`; `assemble` reports the skip once for both gates. `arch-indexer check-mermaid` parses every fenced ```` ```mermaid ```` block using a pure-Python static validator:
- Verifies valid diagram declaration header (`flowchart`, `graph`, `sequenceDiagram`, `classDiagram`, `erDiagram`, `stateDiagram-v2`).
- Verifies non-empty body, balanced `subgraph`/`end` blocks, balanced quotes and bracket delimiters (`[...]`, `(...)`, `{...}`), valid node ID characters, and well-formed edge arrows (`-->`, `-.->`, `==>`, `-- text -->`).
- When `docs/graph.json` exists, verifies that every `AUTO-DIAGRAM:<id>` block matches the exact deterministic output of that graph (using the same parts-first mode as §6.2 when the bundle holds two or more parts), and that every diagram the graph produces has a block in `docs/DESIGN.md` (detecting accidental manual or LLM edits to generated diagrams, and missing generated diagrams).
- Exits **`3`** on any violation, and **`1`** when a `--cache-dir` path exists but is not a directory (the flag is accepted and otherwise only validated).

### 8.4 Plain-Language Descriptions (`docs/arch/descriptions.json`)
`arch-indexer describe plan` reads `docs/arch/overview.json` (exit `1` when missing) and emits bounded description packets to `<cache>/repos/<id>/describe-plan.json` covering every part, group and boundary plus the top `--top-flows` (default `10`) flows, ranked by the entry's distinct reached boundaries, then boundary-ending flows first, then longest step count, then `id`, and selected round-robin across the `ds`, `ext`, `svc`, `res` boundary categories (non-boundary flows fill any remaining slots). Each packet is budgeted to 4,000 estimated tokens (spans, symbols and routes are trimmed to fit, and a target that still cannot fit is marked `over_budget`): a part or flow is its own target, while groups and boundaries are batched up to eight targets per packet, and each packet names a per-packet writer draft path under `docs/arch/.describe-drafts/`. Entries already `fresh` are skipped, and every snippet and docstring in a packet is secret-masked to `[REDACTED]` by the detectors in `arch_indexer.describe` so credentials never reach a writer or a committed description.

`docs/arch/descriptions.json` is the writer-owned payload: schema version `1.0`, a non-empty `writer_model`, and `entries` keyed by an overview id (`part:`, `mod:`, `ds:`, `ext:`, `svc:`, `res:` or `flow:`); `file:`, `ep:`, `fe:` and `sym:` keys are rejected. Each entry carries:
- `summary` (required, at most 160 characters) and `details` (at most 600 characters);
- `status` (`fresh` or `stale`), `span_hash`, a non-empty `citations` list of `path:line` entries (at least one must fall inside the entity's own files), and an optional `verified_by` object (`verdict` is `supported`, `partial` or `disputed`, with a `judge_model` and the `at_commit` it verified);
- for a `flow:` entry, a `title` (at most 60 characters) and `steps[]`, each with a `node_id`, a `narration` (at most 200 characters) and a `citation` inside that step node's file.

`summary`, `details`, titles and narrations pass the plain-language lint (`arch_indexer.humanize.jargon_in`), which rejects generic marketing words and framework jargon unless `[describe] allow_jargon` in `.arch-indexer.toml` exempts them (§6.1); backticked symbol-like identifiers must exist in the index. `describe check` validates the file (including that any `verified_by` carries a `judge_model`, a `supported`/`partial`/`disputed` verdict and an `at_commit`), and, only when it is clean, writes the JSONP twin `docs/arch/descriptions.js` consumed by the viewer (§6.3). Any violation exits `3` with per-entry diagnostics; a missing input file exits `1`. Every `index` run recomputes staleness: an entry whose cited spans hash differently becomes `stale`, a flow also becomes `stale` when one of its steps depends on a stale entry, the entry file is rewritten when its content changed, and `descriptions.js` is regenerated from it.

### 8.5 Cross-Model Claim Verification (`verify-claims`)
Writer and judge must come from different **model families** (e.g., `claude-*` -> `anthropic`, `gpt-*/o1/o3/o4` -> `openai`, `gemini-*` -> `google`, `deepseek-*` -> `deepseek`, `glm-*`/`chatglm-*` -> `zhipu`, `kimi-*`/`moonshot-*` -> `moonshot`, `phi-*` -> `microsoft`, `mistral-*`/`mixtral-*`/`codestral-*` -> `mistral`, `llama-*` -> `meta`, `qwen-*` -> `alibaba`, `grok-*` -> `xai`, resolved from the last recognizable model token so provider or routing prefixes such as `openai/claude-*` and quantization suffixes such as `GPTQ` do not change the family; a name the mapping cannot recognize is refused unless the matching `--writer-family` / `--judge-family` override declares its family, an override is applied only to such unrecognized names and normalized through the same mapping (`claude` -> `anthropic`), and a recognized name always keeps its detected family even when an override is passed); same-family pairs such as `claude-sonnet-*` judging `claude-opus-*` are rejected. Under the **M3(a)** execution model, `arch-indexer` core (`src/arch_indexer/`) remains strictly **0-LLM**: `verify-claims plan` and `verify-claims gate` are deterministic, while external repo-reading judges (dispatched via Firstmate per `skills/arch-indexer/SKILL.md` and the [`judge-rubric.md`](../skills/arch-indexer/judge-rubric.md) contract) have read-only repository access plus `arch-indexer query` (`def`, `refs`, `reach`, `flow-trace`, `file-symbols`, `entrypoints`) and must follow callers/callees rather than emitting `partial` merely because a detail lies outside the primary 80-line packet span.

`arch-indexer verify-claims plan` extracts:
- one claim per `docs/DESIGN.md` and `docs/USER_GUIDE.md` footnote (`DESIGN#<n>`, `GUIDE#<n>`), joining wrapped Markdown lines within a paragraph, list item, or table row and splitting on sentence boundaries while preserving inline code and footnotes (never chopping at physical lines, and bounding at 2,000 characters with `truncated: true` when exceeded instead of silently truncating at 600 characters);
- one claim per uncited technical sentence, list item, or table row in non-exempt `SECTION` blocks (`DESIGN#UNCITED:<line>:<ordinal>`, `GUIDE#UNCITED:<line>:<ordinal>`, where `<ordinal>` distinguishes multiple claims on the same physical line);
- one claim per descriptions entry (`DESC#<id>`) and per flow step (`DESC#<id>#step<i>`).

Each packet carries the primary cited source span (capped at 80 lines and secret-masked with the `arch_indexer.describe` detectors so secret literals and whole PEM private-key blocks become `[REDACTED]`), `citation_is_doc: true` when the cited path is a `.md`/documentation file (e.g., `README.md`) rather than source or config, and `context_hints` (enclosing `symbol_fqname` and `arch-indexer query` commands). It writes `<cache>/repos/<id>/claims-plan.json`.

`arch-indexer verify-claims gate` reads one or more verdict JSONL files (repeatable `--verdicts`) whose rows carry `key`, `verdict` (`supported`, `partial`, `contradicted`, `bad-citation` or `unprovable`), `judge_model`, and optional `evidence`/`note`. It exits `1` when the writer model is empty, when the writer, `--judge-model` or a row's `judge_model` is unrecognized and no matching `--writer-family` / `--judge-family` override is given, when a row lacks an explicit judge identity, when a row's or `--judge-model`'s model family matches `--writer-model`'s family, when one judge supplies more than one verdict for the same claim, when fewer than `--judges` distinct judges voted, when a planned claim has no verdict or lacks a vote from every requested judge, or when the plan or a verdict file is missing or malformed. Consensus uses strict majority quorum `(judges // 2) + 1` (so `--judges 2` requires `2/2` agreement): a claim is `contradicted` when `c_votes >= quorum`, `partial` when `c_votes + p_votes >= quorum`, and `bad-citation` **only** when `b_votes >= quorum` (never `total_flags >= quorum`, so mixed single-flag votes below quorum do not manufacture a `bad-citation`); when a quorum of non-supported flag votes (`c_votes + p_votes + b_votes`) is split across verdicts that reach no bucket, the claim is `disputed`; `unprovable` votes never count as a flag. Totals and the partial-plus-bad-citation rate (which counts a `disputed` claim as at least `partial`) cover only the claims in `claims-plan.json`; verdicts for any other key do not count toward them. The gate passes only when at least one claim was judged, no claim is contradicted, and the partial-plus-bad-citation rate is at or below `--max-partial` (default `0.05`); otherwise it exits `3` and prints the failing keys. `--judges 2` is the release-audit setting.

On completion (pass or fail) the gate rewrites `verified_by` in `docs/arch/descriptions.json` for every judged entry: an entry whose claims are all `supported`/`unprovable` gets `supported`; otherwise an entry with a `disputed` claim gets `disputed`, an entry with only `partial` claims gets `partial`, and an entry with a `contradicted` or `bad-citation` claim is cleared to `null`. An entry with no judged claim keeps its existing `verified_by` untouched. The gate then rewrites the `descriptions.js` twin from the updated file, so the viewer shows the recorded verdicts. The written object carries the judge model(s), the verdict and the repository HEAD commit; a writer must not hand-author it.

### 8.6 Deterministic Architecture Linter (`check-arch`)
`arch-indexer check-arch <repo>` reads `<docs-dir>/graph.json` (plus `<docs-dir>/arch/overview.json` when present, otherwise the graph's own `parts`, and `derive_parts` when neither exists) and `.arch-indexer.toml`, and runs four deterministic checks:
- **Dependency cycles (`DEPENDENCY_CYCLE`)**: strongly connected components of size `>= 2` and bounded elementary cycles over directed module-to-module edges (`mod:* -> mod:*`) built from graph edges (except callback/handler `registers` edges, so a registration-only hop never forms a cycle) and module-level `depends_on` import relationships, with per-hop `file:line` evidence for hops backed by a symbol edge (an import-only hop carries the `depends_on` kind and no evidence site). Each nontrivial SCC is also summarised once in `sccs` (`modules`, `size`, `edge_count` of internal module edges, and up to 5 `sample_edges` with `source`, `target`, `kinds` and up to 3 evidence sites), and text output lists these SCCs before the individual cycles.
- **Dead or unreachable modules (`DEAD_MODULE`)**: non-infra modules (excluding `mod:infra` and modules exempted by `[arch] ignore_dead_modules`) not reachable from any `entrypoint` or `frontend_caller` node through forward graph edges or module-level `depends_on` import relationships. A Vite SPA contributes roots too: `index.html` is read from disk at the repository root and in the directory of every indexed file and each of its ancestors, and roots the module of the `<script type="module" src>` it names, or else of a `main.tsx`/`main.ts` beside it or under its `src/`; the entry script must itself be an indexed file. Modules holding only tool config and data files (`vite.config.*`, `vitest.config.*`, `tsconfig*`, `*.d.ts`, `.toml`, `.yaml`, `.json`, `.sql`, `.md`, `.html`, ...) or only package-metadata files (`__init__.py`, `package-info.java`, `module-info.java`) with no `service` node are not reported. The check is skipped with a note when the graph has neither an `entrypoint`/`frontend_caller` node nor a SPA root.
- **Orphan entrypoints (`ORPHAN_ENTRYPOINT`)**: `entrypoint` nodes (excluding `[arch] ignore_orphan_entrypoints`) with zero incoming and zero outgoing edges (including synthesized resource edges); FastAPI/Starlette lifecycle handlers (`event` entries with route `lifespan`, `on_event:startup` or `on_event:shutdown`) are wired by the framework itself and never flagged, and outbound `frontend_caller` nodes are callers, not entrypoints, and are never flagged.
- **Forbidden-dependency rules (`FORBIDDEN_DEPENDENCY`)**: direct graph edges (and fallback boundary evidence sites) violating `[arch.rules] forbid` entries (`"<source> -> <target>"`) or repeatable CLI `--forbid` rules, matching across `part:*`, `mod:*`, and node/boundary IDs (`ds:*`, `ext:*`, `svc:*`, `res:*`, `ep:*`, `fe:*`, `sym:*`) with exact or glob (`*`, `?`, `[`) matching.

Results are emitted in `--format text` (default) or `--format json` (`valid`, `summary`, `cycles`, `sccs`, `dead_modules`, `orphan_entrypoints`, `rule_violations`, `errors`, `notes`). `--fail-on` selects which violations fail the run: `all` (default) exits **`3`** on any violation, `rules` only on forbidden-dependency violations, `sccs` only on dependency cycles, and `none` never; `--advisory` is an alias for `--fail-on none` and overrides `--fail-on`. The report itself (including `valid`) is unchanged by the policy. A run with no failing violation exits **`0`**; missing `graph.json`, invalid config/rule syntax, or a `--cache-dir` path that exists but is not a directory (the flag is otherwise only validated) exits **`1`**.

`--ai-audit` adds AI-code audit diagnostics (`arch_indexer.checks.ai_audit`). First, forbidden-dependency violations backed only by edges with `metadata.signal == "noise"` (§6.1) are dropped from `rule_violations`, so they no longer count toward `valid` or the exit code; `evidence` violations and any violation whose `(source, target, kind, file, line)` also has a non-noise edge are kept. Second, it reports `dead_fe_routes` (`frontend_caller` nodes with no outgoing `http_request` edge) and `unwired_handlers` (backend HTTP entrypoints with no incoming `http_request` edge, no `calls` edge from another symbol and no resolved in-repo caller in `index.db`). Infra routes (`/health`, `/metrics`, `/actuator*`, `/swagger*`, `/openapi*`, and any route whose last segment is `health`, `healthz`, `livez`, `readyz` or `ping`) are skipped on both sides. Frontend calls to an external origin (`http://`, `https://`, `ws://`, `wss://` or `//`) are skipped; a frontend route with no literal segment (only parameters) or starting with `${` goes to `unresolved_fe_routes` instead of `dead_fe_routes`. An unlinked frontend route with a parameter and at least two literal segments is not dead when it matches at least one backend route non-weakly; up to 5 matched backend handlers then count as wired, while more matches leave them unwired and add a `limitations` note. When `graph.json` has no nodes and the audit falls back to `index.db` API-call entrypoints, a parameterized frontend route links to a backend route only on an exact normalised match. When the repo has indexed files but no in-repo (non-external) frontend caller, `unwired_handlers` is left empty and a `limitations` note says so. Test files are excluded. Both lists are advisory and never affect `valid` or the exit code. The audit reads `index.db` from the cache directory when it exists; without it, the audit works from `graph.json` alone. JSON output gains an `ai_audit` object (`include_infra`, `index_db_used`, `dead_fe_routes`, `unresolved_fe_routes`, `unwired_handlers`, `limitations`, and `summary` with `dead_fe_routes`, `unwired_handlers`, `total_dead_routes` and `filtered_noise_violations`); text output prints an `AI audit:` summary line followed by one `DEAD_FE_ROUTE` or `UNWIRED_HANDLER (advisory)` line per finding. Without the flag the report is unchanged and has no `ai_audit` key.

---

## 9. Firstmate Integration (Thin Skill & Conflict-Free Workers)

### 9.1 Execution Model
- A Firstmate skill (`SKILL.md`) **cannot** dispatch workers itself; it is an instruction document read by the Firstmate orchestrator. (`metadata.internal: true`, if set, only hides the skill from public installers and grants no dispatch privilege.)
- Firstmate **does not write directly to target repositories**; every repo write happens inside a worker checkout/branch or via `arch-indexer` invoked by a worker.

### 9.2 Bounded Worker Sharding (`arch-indexer plan`)
To prevent any single worker from handling a 200k-line repository, `arch-indexer plan` reads `impacted-sections.json`, `master-index.json`, and `graph.json`, and emits `work-plan.json` containing bounded **work packets**:
- Each packet targets a disjoint subset of impacted sections and/or module slices (e.g., the packets `design-sec2-mod-billing` and `design-sec2-mod-orders` both draft canonical section `design-sec2`, and `guide-sec3-admin` drafts `guide-sec3`; the packet id names the slice, while `section_ids` names the canonical section).
- `--by` selects the packet grouping axis and `work-plan.json` records it as `axis`: `parts` is the default when `docs/arch/overview.json` holds at least two derived parts, `modules` otherwise (and by explicit request). Parts-first planning emits one `DESIGN.md` §2 packet per part (sub-splitting a part only when it exceeds a budget) and falls back to `part:root` for unclaimed modules; `--by parts` without part data exits `1`. Pre-rendered diagram IDs and `verified_descriptions` follow the bundle's parts mode (§6.2), not `--by`.
- Budgets per packet (configurable):
  - Default max **15,000 source lines** across assigned modules
  - Default max **800 indexed symbols**
  - Default max **3 doc sections**
- Each packet specifies:
  - `packet_id`
  - `target_doc` (`DESIGN.md` or `USER_GUIDE.md`) and `section_ids`
  - `draft_output_path`: `docs/.drafts/<packet_id>.md` (guaranteed unique per worker)
  - `assigned_modules`, `delta_slice`, and pre-rendered diagram IDs (read-only context); packets whose modules map to a part also carry `assigned_parts`, and in a bundle with two or more parts they carry the `verified_descriptions` (fresh, judge-verified entries) relevant to their part, its boundaries and its flows. On a non-first run `plan` skips an empty-`delta_slice` module slice instead of dispatching a worker for a module that did not change. Structural work is exempt because it is not driven by a source delta: a missing or empty section, and a section whose `AUTO-DIAGRAM` block was edited, still gets its packet (otherwise the zero-source-change `empty_section` path would leave a required section unfillable). First runs still emit every slice, and a fully up-to-date run emits none.
  - `over_budget`, present and `true` only when the packet's module cannot be split further (one flat package, or a fixed depth) and still exceeds a per-worker budget; `plan` also warns on stderr in that case

> [!NOTE] Amendment: Draft File Front-Matter Format
> Each worker draft written to `docs/.drafts/<packet_id>.md` must begin with a YAML front-matter header bounded by `---` declaring its target document and assigned section identifiers:
> ```yaml
> ---
> packet_id: <packet_id>
> target_doc: DESIGN.md  # or USER_GUIDE.md
> section_ids:
>   - design-sec2
> ---
> ```
> For drafts spanning multiple sections, `section_ids` lists each section, and the draft body uses `<!-- SECTION:<id>:START -->` and `<!-- SECTION:<id>:END -->` markers to bound each section. Single-section drafts may omit internal section markers. A draft may end with one trailing `## References` heading holding its local footnote definitions; assembly merges those definitions into the document's References block. Any other prose outside the `SECTION` markers is rejected. A canonical section's start marker may carry an `:exempt` flag (e.g. `<!-- SECTION:design-sec1:START:exempt -->`), which exempts that section from the `check-citations` uncited-section and empty-section checks; section ids are the ones defined by the packaged skeleton for the target document. Local draft footnotes (`[^1]: `path:line` — `symbol``) are extracted and renumbered globally during assembly; definitions inside backtick-fenced code blocks stay literal, and a draft that defines the same local footnote id twice fails assembly with exit 3. Several drafts may target the same section (packets are sharded by module slice); `assemble` wraps each draft's prose in that section in `<!-- SLICE:<packet_id>:START -->` and `<!-- SLICE:<packet_id>:END -->` markers ordered by `packet_id` under the section's one canonical heading. An incremental run replaces only the slices it has drafts for, keeps every other existing slice untouched, and renumbers footnotes across the whole document; drafts must not author `SLICE` markers themselves. A draft naming a section id that does not exist in the target document fails assembly with exit 3, writes no docs, and keeps the drafts. The same applies when a draft body carries prose outside its `SECTION` markers (other than that single trailing `## References` block), an unclosed `SECTION` start marker, a stray or nested `SECTION` marker, a marker block for an id absent from `section_ids`, a repeated marker id, a `SLICE` marker, an `AUTO-DIAGRAM` marker, or a Mermaid block, so drafted prose is never silently discarded. Every `packet_id` must be declared by at most one draft per run; a repeated `packet_id` fails assembly with exit 1, writes no docs, and keeps the drafts. Diagram slots belong to the canonical document: drafts never author `AUTO-DIAGRAM` markers or Mermaid, slots live outside every `SLICE` block, and only tool output rewrites them—`assemble` from `docs/graph.json` where it exists (§7.1), and `index --auto-relocate-citations` on a move-only delta (§5.4). The packaged skeleton ships a `module-overview` slot and a `flow-main` placeholder slot; when `docs/graph.json` exists, `assemble` replaces them with the graph's deterministic `module-overview` and `flow-<domain>` (or, in parts-first mode, `flow-<part-slug>`) diagrams (§7.1, §6.2).

### 9.3 Conflict-Free Parallel Workflow (`SKILL.md`)
The executable orchestrator instructions are owned by [`skills/arch-indexer/SKILL.md`](../skills/arch-indexer/SKILL.md), which covers the 4-step workflow end to end: toolchain preparation and offline indexing with exit-code branching, optional plain-language description planning (§8.4), bounded worker drafting in isolated branches, deterministic assembly with the citation and Mermaid gates, and cross-model claim verification (§8.5) before commit. This spec owns the contracts those steps call (§6, §7, §8 and §9.2) and does not duplicate the step-by-step instructions.

---

## 10. Testing & Progressive Validation Plan

### 10.1 Unit & Component Tests (`pytest` in `arch-indexer`, `vitest` in `viewer-app`)
Built against small, committed fixture repositories under `tests/fixtures/` (Python, TypeScript, Java/Maven, Java/Gradle, Go and infra) and `viewer-app/fixtures/` (viewer app), running fully offline:
- **`test_indexing.py`**:
  - Python fixture: Tier 1 `scip-python` indexing without installing external packages; verifies unresolved external imports are recorded without error.
  - TypeScript fixture: Tier 1 `scip-typescript` indexing and Tier 2 `tree-sitter` fallback when `tsconfig`/deps fail.
  - Java/Maven fixture: multi-module detection, Tier 2 fallback when Maven build fails/offline, verifying per-file `tier` and `fallback_reason` recording.
  - Memory limit flags (`NODE_OPTIONS`, `JAVA_TOOL_OPTIONS`) verified in subprocess invocations.
- **`test_gradle.py`**:
  - Gradle detection for Groovy and Kotlin DSL builds, including `settings.gradle*` `include` subprojects, single-project and multi-project units, and mixed Maven/Gradle repositories.
  - Tier 1 `--build-tool=gradle` arguments and the multi-project root run, per-subproject fallback when that root run omits a unit, Gradle failure classification (`gradle_unresolved_artifact`, OOM), Tier 2 end to end through parts and the dependency catalog, and Gradle manifest hashing for incremental reindexing.
  - Pinned Gradle runtime install (zip extraction and path-traversal guard), `toolchain status` reporting, `toolchain ensure` warnings, `toolchain prime` and the `--gradle-arg` / `--gradle-online` CLI flags.
- **`test_go_plugin.py`**:
  - Go detection with `vendor/` skipped, one unit per `go.mod` (a nested module's packages resolve only through their own module path) and a root unit for standalone `*.go` files.
  - Tier 2 `tree-sitter-go` symbols, docstrings and visibility; Tier 1 fallback when host `go`/`scip-go` is unavailable and synthetic SCIP ingest when it is.
  - `net/http`/`gin`/`echo`/`chi` route entrypoints plus `package main` and `cobra` commands, with an in-repo HTTP server never classified as an outbound sink.
  - `toolchain ensure`/`toolchain status` for `scip-go`, and an end-to-end `go_service` fixture run covering graph data stores/external sinks, `go.mod` dependency entries, queries and citation relocation.
- **`test_delta.py`**:
  - First run (no prior state -> exit `2`, all files `added`, all sections impacted).
  - Unchanged second run (exit `0`, `NO_CHANGES`).
  - Line-shift-only edit (0-token citation relocation -> exit `0`).
  - Symbol body modification (exit `2`, only citing sections impacted).
  - File deletion (purged from `index.db` and `graph.json`, listed in `deleted_files`, citing sections invalidated).
- **`test_graph_and_mermaid.py`**:
  - Graph JSON schema validation (`modules`, `files`, `nodes`, `edges`, `data_stores`, `external_sinks`, per-node/edge `confidence`).
  - Deterministic Mermaid generation, node/edge budget collapsing and truncation, and `check-mermaid` pass/fail cases including AUTO-DIAGRAM match, edited-block and missing-block failures.
  - `flow-viewer.html` generation check (valid embedded JSON, zero external URLs).
- **`test_query.py`**:
  - `def`, `refs`, `file-symbols`, `entrypoints`, `module-summary`, `flow-trace` accuracy and performance.
- **`test_citations.py`**:
  - Valid citations pass; missing file, out-of-range line, wrong symbol, shifted line, and dangling footnote all fail with exit `3` and exact diagnostic codes.
  - File-to-section mapping accurately isolates impacted sections.
- **`test_planner.py`**:
  - Large synthetic index splits into multiple bounded packets under line/symbol budgets with disjoint draft paths.
  - `plan --by parts|modules` axis selection, one packet per part for `design-sec2`, `assigned_parts`/`verified_descriptions` payloads, and the `modules` fallback for single-part bundles.
- **`test_assembler.py`**:
  - `assemble` merges drafts, patches only impacted sections, globally renumbers footnotes, injects diagrams, deletes drafts, and enforces validation gates.
- **`test_describe_check.py`**: description packet planning, the `describe check` schema/citation/jargon/span-hash gate, staleness tracking on `index`, and `describe plan` output.
- **`test_humanize.py`**: plain-language identifier naming and the banned-jargon lint.
- **`test_secret_masking.py`**: secret detection and masking in description packets (no credential reaches a packet or `descriptions.json`).
- **`test_claims_gate.py`**: cross-model claim planning, judge/writer conflict refusal, judge quorum and per-claim coverage, `--max-partial` threshold, and CLI exit codes.
- **`test_mermaid_parts.py`**: parts-first Mermaid generation and `check-mermaid` AUTO-DIAGRAM verification in parts mode.
- **`test_check_arch.py`**: `check-arch` dependency cycles, dead/unreachable modules, orphan entrypoints, `[arch.rules] forbid` / `--forbid` rules, ignore exemptions, JSON/text output, and exit codes.
- **`test_check_arch_sccs.py`**: `check-arch` SCC summaries, `registers`-edge exclusion from cycle detection, and the `--fail-on` / `--advisory` exit-code policy.
- **`test_dataflow_runner.py` / `test_sarif_normalise.py` / `test_rulegen.py`**:
  - Dataflow persistence scope (a full run replaces, an `--entry` or trimmed run merges), the `mixed` sidecar header, SARIF/Joern normalisation and entry matching, and deterministic rule-pack generation aligned with the boundary rules.
- **`test_dataflow_optional.py`**: dataflow stays optional — `index` outputs stay byte-identical with or without rows, a missing engine exits `4`, and `toolchain ensure --with` verifies SHAs while plain `ensure` installs no engines.
- **`test_dataflow_cli.py`** (marked `engine`): end-to-end Opengrep runs over committed fixtures, skipped when the engine is not installed in the cache or `unshare -rn` is not permitted. The CI `dataflow` job installs the engine with `arch-indexer toolchain ensure --with opengrep`, enables unprivileged user namespaces when the kernel restricts them, and runs this file with no skips (it fails on one); it runs on push to `main`, nightly, and on pull requests touching `dataflow/`, `rules/dataflow/`, `tests/test_dataflow_cli.py`, the toolchain module or its pin, or `.github/workflows/ci.yml`.
- **`viewer-app/test/`** (Vitest, `jsdom`):
  - The v2 viewer app shell: chunk/search loading with byte-size check, deterministic ELKjs layout, five-level drill-down views with the 300-node cap, and canvas interaction (double-click drills into a node instead of zooming). `descriptions.test.tsx` covers node summaries, the stale badge, and flow-banner narration. Run with `make viewer` (`npm ci && npm run build && npm test`) or the CI `viewer` job, which runs `npm ci`, `npm test` and `npm run build` (including `tsc --noEmit`) and fails when the committed `viewer/dist/` is stale; `make check` stays Python-only.
- **`tests/e2e_viewer/test_file_url.py`** (`browser` marker):
  - Headless Chromium drives the generated `docs/flow-viewer.html` over `file://` through the overview -> part -> group -> file -> symbol drill-down plus one played flow, and asserts zero console errors; a second case indexes a CI_Platform-shaped multi-part repo and checks the overview fits the viewport with every card inside the canvas, then that clicking a card opens the Inspector without changing the summary bar's height or moving the graph, so the double-click still drills into that card. It needs the `[browser]` extra (`pip install -e ".[dev,browser]"`) and `python -m playwright install --with-deps chromium`, and skips when Playwright/Chromium or the pre-built `viewer/dist/` is missing; the CI `browser` job runs it and fails on a skip.

### 10.2 Progressive End-to-End Validation Plan
Execute sequentially against real repositories, gating each stage on passing `check-citations`, `check-mermaid`, RAM ceiling (< 4.5 GB peak RSS), and visual inspection of `docs/DESIGN.md`, `docs/USER_GUIDE.md`, and `docs/flow-viewer.html`:

| Stage | Target Repository Profile | Primary Verification Goals |
| :--- | :--- | :--- |
| **Stage 1** | Small public Python repo (~6 files, FastAPI service) | Tier 1 `scip-python` without target venv, FastAPI route & DB sink detection, full first-run docs + viewer, incremental delta & delete test. |
| **Stage 2** | Small public TypeScript repo (~100 files, Docker) | Tier 1 `scip-typescript` (and forced Tier 2 fallback test), infra/Docker scanning, multi-module graph filtering and entrypoint-to-sink tracing in `flow-viewer.html`. |
| **Stage 3** | Large Python + TypeScript repo (`CI_Platform`) | Multi-language unified graph (TS callers -> Python APIs), whole-package indexing within 7 GB RAM, bounded parallel worker sharding, conflict-free draft assembly, incremental patch of only impacted sections. |
| **Stage 4** | Large Java/Maven multi-module repo (~1,000 Java files + TS frontend, private artifacts) | Per-module Maven indexing, graceful Tier 2 `tree-sitter-java` fallback where private artifacts are unavailable, per-file tier reporting, Mermaid aggregation budgets, and bounded worker sharding across ~1,000+ files. |

---

## Disagreements

1. **Auto-installing full JDK/Maven toolchains into the tool-local cache (Owner Goal 4)**:
   - *Position*: `arch-indexer` should automatically fetch and pin the lightweight indexers (`scip-python`, `scip-typescript`, `scip-java`) into `<cache>/tools/`, but should **prefer host-installed `java`/`mvn`** (and fall back to Tier 2 `tree-sitter-java` if absent) rather than unconditionally downloading a ~300+ MB JDK and Maven distribution by default.
   - *Reason*: On a 7 GB host and especially for repos requiring private Maven artifacts, an auto-downloaded JDK/Maven often lacks the host's corporate CA truststore and `~/.m2/settings.xml` configuration, causing Tier 1 failures anyway. Making portable JDK/Maven download opt-in (`--fetch-runtime`) keeps default installs fast, small, and predictable.

2. **Committing volatile cache files "only alongside a docs update" (Correction 5)**:
   - *Position*: Never commit `index.db`, raw `.scip` files, or binary caches into the target repository—even alongside a docs update. Keep all SQLite and temporary caches strictly in `<cache>/repos/<id>/`.
   - *Reason*: SQLite files are opaque binaries that bloat git history on every doc update and produce unresolvable merge conflicts across branches. If cross-machine incremental delta detection is later desired in git, only a small, deterministically sorted JSON state file (`state.json` containing file and symbol signatures) should ever be considered for opt-in commit, never `index.db`.

3. **Unconstrained code-generated Mermaid diagrams on ~1,000-file repos (Owner Goal 2)**:
   - *Position*: Keep Mermaid generation 100% deterministic in code as requested, **provided** strict node/edge aggregation budgets (`35` nodes, `60` edges) are enforced.
   - *Reason*: Rendering a raw unaggregated call graph for a 1,000-file multi-module Java + TS repo into Mermaid produces unreadable diagrams that fail to communicate architecture. Code-generated Mermaid should show bounded module-level and focused entrypoint-to-sink slices, deferring full-graph exploration to `docs/flow-viewer.html`.

4. **Deep dataflow engines**:
   - *Position*: Use **Opengrep as the default** deep-dataflow engine and **Joern as opt-in**, installed only on request (`toolchain ensure --with opengrep|joern`) and invoked strictly as subprocesses—never linked, vendored or bundled. Opengrep is LGPL-2.1; Joern is Apache-2.0 and needs JDK >= 17.
   - *Reason*: The owner explicitly approved adding both engines and asked why an LGPL licence would be a barrier, because subprocess invocation keeps the licence boundary at the process boundary and adds no linked code to `arch-indexer`'s FSL-1.1-ALv2 distribution. Keeping both engines opt-in leaves the default install path unchanged, and Joern stays opt-in so its JDK 17 prerequisite never becomes part of that path.
