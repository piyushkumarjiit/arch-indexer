type: added

`docs generate --verify-claims` now checks the generated documentation with a judge model from a different model family, chosen with `--judge-provider`, `--judge-model` and `--judge-base-url`. Every claim is judged and the run fails unless the `verify-claims gate` passes; a judge from the writer's model family is refused before any LLM call.
