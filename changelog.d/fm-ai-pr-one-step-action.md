type: added

Added a root composite GitHub Action (`action.yml`) so callers can run `arch-indexer pr-check` in a single `uses: piyushkumarjiit/arch-indexer@<sha>` step without duplicating the ref, installing from `github.action_path` into a `$RUNNER_TEMP` virtual environment, checking for base commit history (`fetch-depth: 0`), falling back to the job summary when the job token cannot write PR comments (such as forks), and propagating the check exit code after comment and summary output.
