---
name: arch-indexer
description: Load when indexing a target repository or generating and updating architecture documentation (docs/DESIGN.md, docs/USER_GUIDE.md, docs/graph.json, docs/flow-viewer.html, the docs/arch/ bundle) with arch-indexer.
user-invocable: false
metadata:
  internal: true
---

# arch-indexer

Orchestrator instructions for executing the 4-step conflict-free documentation workflow.

> **Implementation status**: The toolchain, indexing, graph export, planning, assembly, and validation steps are implemented. See the current limits in the repository [README](../../README.md).

## Orchestration Invariants

1. **Target repository write boundary**: Firstmate orchestrator NEVER writes directly to the target repository itself. Every file write occurs inside an isolated worker git branch or via CLI commands executed by a worker.
2. **Concurrency cap**: Dispatch at most `K` parallel workers (configurable, default: `K=3`).
3. **Deterministic verification**: Accept documentation updates only after `arch-indexer check-citations` and `arch-indexer check-mermaid` exit with code `0`.

## CLI Exit Codes

The meaning of each exit code is owned by spec section 7.2. This table records only the orchestrator action:

| Code | Constant | Orchestrator Action |
| :--- | :--- | :--- |
| `0` | `EXIT_OK` / `EXIT_NO_CHANGES` | No documentation work is needed. Terminate workflow immediately; skip LLM worker dispatch. |
| `1` | `EXIT_ERROR` | Abort workflow and report error to supervisor (invalid flags, unreadable repository, an unusable `--drafts-dir`/`--diagrams` path, or one `packet_id` declared by more than one draft). |
| `2` | `EXIT_DELTA_DETECTED` | Proceed to planning and worker dispatch. |
| `3` | `EXIT_VALIDATION_FAILED` | For `check-citations`, `check-mermaid`, `check-arch` and `assemble`: citation drift/breakage, missing symbol, uncited technical section, invalid Mermaid syntax, an `AUTO-DIAGRAM` block that differs from `docs/graph.json` or a graph-generated diagram with no block, missing draft section, or any other violation of the draft-file contract in spec §9.2; dispatch a targeted fix worker for the failing section(s). Only `check-citations` fails on an empty required section; `assemble` runs that gate without the empty-section requirement, and the next `index` run re-impacts them. For `check-arch`: dependency cycles, dead/unreachable modules, orphan entrypoints, or forbidden-dependency rule violations (report in Step 4). For `index`: the relocation was rolled back and the previous snapshot kept, so abort workflow and report stderr. |
| `4` | `EXIT_TOOLCHAIN_MISSING` | Required Tier 1 indexer or its runtime unavailable during a `--strict-tier1 --offline` run. Abort workflow and report missing toolchain. |

---

## 4-Step Conflict-Free Workflow

### Step 1: Toolchain Preparation, Indexing & Planning (0 LLM Tokens)

#### 1a. Toolchain Ensure (Online)
When network access is available, install required language indexers into the local cache:
```bash
arch-indexer toolchain ensure --repo <repo>
```
*Note: network access is limited to toolchain installation/priming and the explicit `--maven-online` / `--gradle-online` flags (spec §1). Ensure runs here and automatically inside `index` unless `--offline` is passed; step 1b runs `--offline`, so no network access occurs there. Optional status inspection: `arch-indexer toolchain status --repo <repo>`, which reports host Python, Node, Go (`>= 1.21` for `scip-go`) and Maven versions against the repository's `RequireMavenVersion` range and the pinned version, plus host Gradle availability. When the host is below the repo requirement or a runtime is missing or unusable, `toolchain ensure --fetch-runtime` fetches the pinned portable Maven and Gradle and indexing uses it.*

*Java (Maven/Gradle) prerequisite: scip-java builds Maven modules in offline mode (`-o`) and Gradle builds in offline mode (`--offline`, using `./gradlew` or `gradle`). Prime the local cache once, online, with `arch-indexer toolchain prime --repo <repo>` (runs Maven `clean install` or Gradle `classes testClasses`) so sibling-module and external dependencies resolve; a cold local cache otherwise forces Java units to Tier 2. `--fetch-runtime`, `--cache-dir`, repeatable `--maven-arg=<arg>`, and repeatable `--gradle-arg=<arg>` are accepted.*

#### 1b. Index Repository & Detect Delta (Offline)
Run offline deterministic indexing with automatic citation line-shift repair:
```bash
arch-indexer index <repo> --offline --auto-relocate-citations
```
*Optional flags: `--tier2-only` (skip all Tier 1 compiler indexers and use Tier 2 `tree-sitter` only; rejected with `--strict-tier1` or `--strict-tier1-any`; returning unchanged units to compiler indexing requires `--force-full`), `--strict-tier1`, `--strict-tier1-any` (exit 4 when any Tier 1 unit falls back, for any reason, online or offline; `index.db` is left intact), `--force-full`, `--node-max-heap-mb 2048`, `--jvm-max-heap-mb 2048`, `--unit-timeout-sec 300`, `--max-parallel-units 1` (concurrent Tier 1 unit indexing; each holds its own Node/JVM heap), `--docs-dir docs`, `--maven-online` (drop Maven's `-o`), repeatable `--maven-arg=<arg>` (forward extra Maven arguments; use `=` when the value starts with `-`), `--no-maven-reactor` (multi-module Maven reactors are auto-detected and indexed with one scip-java run at the reactor root, falling back per module when it yields nothing; this flag forces one run per module), `--gradle-online` (drop Gradle's `--offline`), and repeatable `--gradle-arg=<arg>` (forward extra Gradle arguments). Multi-project Gradle builds run once at `settings.gradle*` root and fall back per subproject when needed. `--include-tests` also compiles tests (`test-compile` / `compileTestJava`). Check `<cache>/repos/<id>/index.db` unit tiers with `arch-indexer query [<repo>] units`.*

*Offline & Tier-2-only indexer matrix: with no flags, all languages use their compiler indexer when available; with `--offline`, Rust and C# fall back to `tree-sitter` (`offline_unsupported`, without starting `rust-analyzer` or `scip-dotnet`), while Java/Go/Python/TS keep using their offline compiler indexers (and an unchanged SCIP unit from an earlier online run is kept untouched); with `--tier2-only`, all languages use `tree-sitter` (`tier2_only`).*

Evaluate exit code:
- **`0` (`EXIT_NO_CHANGES`)**: Documentation is up to date, either because the repository is unchanged and every required section has a body, or because the only change was line shifts that `--auto-relocate-citations` repaired with no section left impacted. Stop immediately; report documentation is up to date.
- **`2` (`EXIT_DELTA_DETECTED`)**: Delta detected (or initial run), or a relocated document still has an impacted section. Proceed to Step 1c.
- **`3` (`EXIT_VALIDATION_FAILED`)**: Citations still fail after relocation; the documents were restored. Abort workflow and report stderr.
- **`1`, `4`**: Fatal error or missing toolchain. Abort workflow and report stderr.

#### 1c. Plain-Language Descriptions (Optional / Recommended)
Before drafting docs, plan bounded description packets for parts, groups, boundaries, and top flows:
```bash
arch-indexer describe plan <repo>
```
Dispatch one writer per packet, each writing only that packet's `draft_output_path` under `docs/arch/.describe-drafts/` (scratch, never committed; spec §2.3) and citing code spans from the packet while avoiding banned jargon. One writer then merges the fragments into the writer-owned `docs/arch/descriptions.json` and verifies it, which emits `docs/arch/descriptions.js` on pass:
```bash
arch-indexer describe check <repo> --input docs/arch/descriptions.json
```

#### 1d. Bounded Worker Planning
Partition impacted sections into bounded work packets (`--by parts` is the default when 2+ parts exist; `--by modules` stays available):
```bash
arch-indexer plan <repo> --by parts --max-lines-per-worker 15000 --max-symbols-per-worker 800 --max-sections-per-worker 3
```
Read generated `<cache>/repos/<id>/work-plan.json`:
- If work plan contains 0 packets: stop and report no impacted sections.
- Otherwise: extract packets (`packet_id`, `target_doc`, `section_ids`, `draft_output_path`, `assigned_modules`, `delta_slice`) and proceed to Step 2.

---

### Step 2: Dispatch Bounded Section Workers (Parallel, Isolated Branches)

#### 2a. Concurrency & Isolation Controls
- Cap concurrent workers to `K` (configurable, default: `3`).
- When total packets > `K`, process packets using a worker pool of size `K`.
- Dispatch exactly one bounded worker per packet in `work-plan.json`.
- Each worker runs in its own isolated branch: `arch-indexer/draft-<packet_id>`.
- Each worker writes ONLY to its designated draft file: `docs/.drafts/<packet_id>.md`.
- Workers NEVER write directly to `docs/DESIGN.md`, `docs/USER_GUIDE.md`, or repository source files.

#### 2b. Mandatory Worker Rules
Instruct every section worker to follow these rules:
1. **Scope boundary**: Read only assigned packet definition, `master-index.json`, `index-delta.json`, and existing section text if updating an existing section.
2. **Draft file contract**: Begin the draft with YAML front-matter declaring `packet_id`, `target_doc` and `section_ids`, and bound each section of a multi-section draft with `<!-- SECTION:<id>:START -->` / `<!-- SECTION:<id>:END -->` markers. A draft may end with one trailing `## References` heading for its local footnote definitions; any other prose outside the markers is rejected. Never author `SLICE` or `AUTO-DIAGRAM` markers. The full contract is spec §9.2.
3. **Targeted reads & query CLI**: Never load entire large files into context. Use targeted line-range reads and local index queries (`<repo>` is optional when running inside an indexed repo or subdirectory):
   - `arch-indexer query [<repo>] def <symbol>`
   - `arch-indexer query [<repo>] refs <symbol> --limit 100` (each row includes `<- caller`; filter with `--kind call,read,write,type,import|all`, disable class member calls with `--no-members`, include interface/supertype callers with `--via-dispatch`)
   - `arch-indexer query [<repo>] file-symbols <rel-path>`
   - `arch-indexer query [<repo>] units`
   - `arch-indexer query [<repo>] entrypoints --module <mod> --limit 100` (filter with `--kind <kind>` or `--grep <substring>`)
   - `arch-indexer query [<repo>] module-summary <mod>` (bounded summary by default; use `--section` for `files`, `symbols`, or `entrypoints`, or `arch-indexer query [<repo>] module-summary <mod> --section all --limit 100000` when the full listing is needed)
   - `arch-indexer query [<repo>] flow-trace <entrypoint-id>`
   - `arch-indexer query [<repo>] reach <symbol>`
   Module commands accept the packet's `mod:<key>` id, its bare key, or a dotted package slice. `def`, `refs` and `reach` accept `fqname`, `Owner#member`, `Owner::member`, trailing `(args)` signatures, and `path/to/File.ext:LINE`.
4. **Never author or edit Mermaid**: Explain code and pre-rendered diagrams. Never create or edit ```` ```mermaid ```` diagram blocks (Mermaid is generated deterministically by the indexer).
5. **Cite every claim**: Format every citation as a local footnote:
   `[^n]: `file_path:line` — `symbol``
   Use the definition line reported as `symbol_line` by `entrypoints --json`, not the `line` discovery/annotation line.
6. **Clear writing & footnote preservation**: Keep sentences short (one claim per sentence), use active voice and concrete subjects (module, command, or role name), and state the condition before the action in procedures (`If X fails, run Y`). When splitting or shortening sentences, keep every `[^n]` footnote attached to the exact clause it supports.
7. **Pre-completion citation & style checks**: Run before finishing:
   ```bash
   arch-indexer check-citations <repo> --file docs/.drafts/<packet_id>.md
   arch-indexer check-style <repo> --file docs/.drafts/<packet_id>.md
   ```
   Fix all citation errors (exit `3`). For style, fix absolute failures (`STYLE-06`, `STYLE-11`, `STYLE-14`, `STYLE-15`, `STYLE-16`, `STYLE-02-outlier`, `FACT-01`) and stop after **one** rewrite pass on percentage rules. Do not complete until citation verification exits `0`.

#### 2c. Per-Packet Worker Instruction Template
Use this template when dispatching each section worker:

```text
You are a documentation worker assigned to packet: {{packet_id}}.

Target Document: {{target_doc}}
Assigned Sections: {{section_ids}}
Draft Output Path: docs/.drafts/{{packet_id}}.md
Assigned Modules: {{assigned_modules}}

Rules:
1. Work in your own isolated git branch: arch-indexer/draft-{{packet_id}}.
2. Write ONLY to docs/.drafts/{{packet_id}}.md. Never edit docs/DESIGN.md or docs/USER_GUIDE.md directly.
3. Begin the draft with YAML front-matter declaring packet_id: {{packet_id}}, target_doc: {{target_doc}}, and section_ids for {{section_ids}}. Bound each section with <!-- SECTION:<id>:START --> / <!-- SECTION:<id>:END --> markers when the draft spans several sections. A single trailing `## References` heading may hold the draft's footnote definitions; any other prose outside the markers is rejected. Never author SLICE or AUTO-DIAGRAM markers (see spec §9.2).
4. Read only your packet definition, master-index.json, index-delta.json, and existing section text (if updating).
5. Do not load large source files into context. Use targeted line-range reads and query commands (`<repo>` is optional from inside an indexed repo or subdirectory):
   - arch-indexer query [<repo>] def <symbol>
   - arch-indexer query [<repo>] refs <symbol> --limit 100
     (rows include `<- caller`; filter with --kind, skip class member calls with --no-members, include supertype callers with --via-dispatch)
   - arch-indexer query [<repo>] file-symbols <rel-path>
   - arch-indexer query [<repo>] units
   - arch-indexer query [<repo>] entrypoints --module <mod> --limit 100
   - arch-indexer query [<repo>] module-summary <mod>
     (pass --section files|symbols|entrypoints|all --limit 100000 only when the full list is needed)
   - arch-indexer query [<repo>] flow-trace <entrypoint-id>
   - arch-indexer query [<repo>] reach <symbol>
6. NEVER author or edit Mermaid diagrams. Diagrams are generated deterministically by arch-indexer. Describe architectures and flows in direct explanatory text.
7. Copy exact symbol, route, and env-var names from `packet.writing_context` instead of recalling them from memory.
8. Support every technical assertion with a footnote citation:
   [^n]: `file_path:line` — `symbol`
   Cite the definition line reported as `symbol_line` by `entrypoints --json`, not the discovery/annotation `line`.
9. Clear writing: one architectural claim per sentence; active voice; concrete subjects; condition before action in procedures (`If X fails, run Y`). When splitting sentences, keep every `[^n]` footnote attached to the exact clause it supports.
10. Before completing, verify your draft citations and style:
   arch-indexer check-citations <repo> --file docs/.drafts/{{packet_id}}.md
   arch-indexer check-style <repo> --file docs/.drafts/{{packet_id}}.md
   Resolve all citation errors until check-citations exits 0. For style, fix absolute failures (STYLE-06/11/14/15/16, outliers, FACT-01) and stop after one rewrite pass on percentage rules.
11. Commit docs/.drafts/{{packet_id}}.md to your branch and report completion.
```

---

### Step 3: Deterministic Assembly Worker (Single Writer)

After all section workers complete with exit code `0`:

#### 3a. Single Assembly Worker Dispatch
Dispatch exactly ONE assembly worker on a clean assembly branch (e.g. `arch-indexer/assemble`).

#### 3b. Merge Draft Branches (Conflict-Free)
Merge all worker draft branches `arch-indexer/draft-<packet_id>` into the assembly branch.
Merges are conflict-free because each worker wrote exclusively to its unique `docs/.drafts/<packet_id>.md`.

#### 3c. Execute Assembly
Run deterministic assembly:
```bash
arch-indexer assemble <repo> --drafts-dir docs/.drafts --docs-dir docs
```

The assembly command automatically:
1. Starts a missing `docs/DESIGN.md` or `docs/USER_GUIDE.md` from its packaged skeleton.
2. Patches updated sections into `docs/DESIGN.md` and `docs/USER_GUIDE.md` (untouched sections and sibling slices preserved).
3. Renumbers footnotes globally across each document into sequential `[^1]..[^N]` entries in `## References`.
4. Injects Mermaid into `AUTO-DIAGRAM` slots. When `docs/graph.json` exists, it derives the mapping from that graph and rewrites every slot to match, inserting missing `flow-<domain>` slots and dropping slots the graph does not produce, so a fresh document passes `check-mermaid`; `--diagrams <json>` is optional and the graph-derived diagrams win (spec §7.1).
5. Leaves graph export (`docs/graph.json`, `docs/flow-viewer.html`) to `arch-indexer index`; `assemble` does not write them.
6. Executes validation gates (`check-style` runs in `advisory` mode by default; pass `--style-gate error` or set `[style] gate = "error"` to enforce):
   ```bash
   arch-indexer check-citations <repo> --docs-dir docs
   arch-indexer check-mermaid <repo> --docs-dir docs
   arch-indexer check-style <repo> --docs-dir docs
   ```
7. Deletes the consumed `*.md` drafts from `docs/.drafts/` (and the directory itself once empty) only after all enforcing gates pass; a failed gate exits `3` and keeps the drafts for the targeted fix pass.

#### 3d. Gate Verification, Cross-Model Claim Check & Targeted Fixes
- If `assemble` exits `0`: run cross-model claim verification under the **M3(a) Repo-Reading Judge Contract** (see [judge-rubric.md](judge-rubric.md); `verify-claims plan`/`gate` stay strictly 0-LLM, and these orchestrator-dispatched workers are distinct from the opt-in `docs generate --verify-claims` HTTP judge):
  ```bash
  arch-indexer verify-claims plan <repo> --docs-dir docs
  ```
  1. **Cross-family judge dispatch**: Dispatch `--judges` (default `1`; use `--judges 2` for release audits) independent judge worker(s) from a **different model family** than `writer_model` (e.g., `anthropic`, `openai`, `google`, `deepseek`). Same-family pairs (e.g., `claude-sonnet-*` judging `claude-opus-*`) are rejected by `verify-claims gate`.
  2. **Repo-reading & query access**: Give each judge worker a bounded batch of `claims-plan.json` **plus** read-only access to the target repository, `rg`, and `arch-indexer query` (`def`, `refs`, `reach`, `flow-trace`, `file-symbols`, `entrypoints`). Never judge solely from the 80-line packet `span_text`.
  3. **Anti-starvation rule**: A judge may **never** emit `partial` ("not shown in span") without first reading the cited file, following callers/callees via `arch-indexer query`, and running repo-wide `rg` for contradictory implementations.
  4. **Doc-citation rule**: When `citation_is_doc` is `true` (e.g., citing `README.md`), the judge **must** verify the underlying source/config implementation via `arch-indexer query` / `rg`, never trusting prose in another `.md` file.
  5. **Uncited claims**: Verify `source_type == "uncited"` claims with the same rigor against the codebase.
  6. **Output schema**: Each judge writes JSONL rows `{key, verdict, judge_model, evidence, note}` (with an explicit `judge_model` on every row and `note` naming the specific factual defect and `file:line` for any non-`supported` verdict, per [judge-rubric.md](judge-rubric.md)).
  Then gate the docs and descriptions (`--judges 2` for release audits):
  ```bash
  arch-indexer verify-claims gate <repo> --verdicts verdicts.jsonl --writer-model <writer-id> --judges 1
  ```
  Never hand-author `verified_by` in `descriptions.json`: the gate writes it for every judged entry (and clears it on any `contradicted`/`bad-citation` claim), and `describe check` validates its shape.
  If `verify-claims gate` exits `3`, dispatch targeted fix workers for the failing claims and re-assemble; if it exits `0`, proceed to commit (Step 3e).
- If `assemble` exits `3` (`EXIT_VALIDATION_FAILED`):
  1. Inspect error diagnostics from `check-citations`, `check-mermaid`, or `check-style` (when `--style-gate error` or `[style] gate = "error"` is active; the drafts are retained).
  2. Identify specific failing section(s).
  3. Dispatch a targeted worker only for the failing section(s). For style failures, fix absolute failures (`STYLE-06`, `STYLE-11`, `STYLE-14`, `STYLE-15`, `STYLE-16`, `STYLE-02-outlier`, `FACT-01`), stop after **one** rewrite pass on percentage rules, and keep every `[^n]` footnote attached to its clause.
  4. Re-run assembly after fixes.
- If `assemble` exits `1`: Abort and report error.

#### 3e. Commit Canonical Documentation
Commit ONLY the canonical documentation artifacts this run produced:
- `docs/DESIGN.md`
- `docs/USER_GUIDE.md`
- `docs/graph.json`
- `docs/flow-viewer.html`
- `docs/arch/` (the whole bundle `index` writes: `overview.json`, `chunks/`, `vendor/`, the `null` sidecar stubs and `dependencies.json`; layout in spec §2.3)

*Never commit `index.db`, `.scip` binaries, draft files (including `docs/arch/.describe-drafts/`), or cache directories.*

---

### Step 4: Summary Report

Compile and emit a structured summary report containing:
- **Repository & Run Metadata**: Target repository path, commit SHA, and timestamp.
- **Indexing Coverage**: Files and symbols indexed by tier (`Tier 1 scip` vs `Tier 2 tree-sitter`).
- **Toolchain Diagnostics**: Fallback reasons, missing optional runtimes, and warnings.
- **Unresolved References**: Total unresolved symbols/imports recorded, split into external third-party symbols and in-repo symbols (only in-repo ones are an index defect).
- **Documentation Updates**: List of modified sections in `docs/DESIGN.md` and `docs/USER_GUIDE.md`.
- **Architectural Gaps**: Run `arch-indexer check-arch <repo> --format json` and report any dependency cycles, dead/unreachable modules, orphan entrypoints, or forbidden-dependency rule violations detected.
- **Validation Gates**: Confirmation of exit `0` for `check-citations` and `check-mermaid`.
