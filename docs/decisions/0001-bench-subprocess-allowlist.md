# Decision: Accept SA001 (`dangerous-subprocess-use-audit`) in `bench/run.py`

- **Finding:** `SA001` (`python.lang.security.audit.dangerous-subprocess-use-audit`) on the single `subprocess.Popen` call in `run_timed_cmd` in `src/arch_indexer/bench/run.py` (line 77).
- **Status:** Accepted.
- **Rationale:**
  - `src/arch_indexer/bench/run.py` is dev-only benchmark runner code and is never reached from user input.
  - `run_timed_cmd` validates all commands via `_parse_allowed_cmd` against a closed executable allowlist (`git` and `sys.executable -m arch_indexer`); `/usr/bin/time` is never caller-supplied and is only prepended internally with fixed `-f %M -o <rss_file>` arguments when RSS capture is requested, uses `shell=False` with list `argv`, and has a unit test verifying rejection (`ValueError`) for disallowed commands.
- **Scope:** The inline `# nosemgrep` suppression is scoped to `src/arch_indexer/bench/run.py` only.
