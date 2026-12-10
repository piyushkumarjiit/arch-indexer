# Decision: Accept SA001 (`dangerous-subprocess-use-audit`) in `bench/run.py`

- **Finding:** `SA001` (`python.lang.security.audit.dangerous-subprocess-use-audit`) on `subprocess.Popen` in `src/arch_indexer/bench/run.py` (line 131).
- **Status:** Accepted.
- **Rationale:**
  - `src/arch_indexer/bench/run.py` is dev-only benchmark runner code and is never reached from user input.
  - `run_timed_cmd` validates all commands via `_parse_allowed_cmd` / `_parse_inner_cmd` against a closed executable allowlist (`git`, `sys.executable -m arch_indexer`, and `/usr/bin/time` wrapping one of those), uses `shell=False` with list `argv`, and has a unit test verifying rejection (`ValueError`) for disallowed commands.
- **Scope:** The inline `# nosemgrep` suppression is scoped to `src/arch_indexer/bench/run.py` only.
