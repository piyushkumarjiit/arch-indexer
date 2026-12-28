type: internal

The benchmark harness gains `arch_indexer.bench.draw_fresh` for a deterministic, seed-hashed draw of unseen public projects (skipping templates, examples and anything in `benchmarks/corpus.toml` or `--exclude-file`), and its totals and printed per-project summary now report median recall, projects at 90% or better, the worst project and the outside-service false-positive rate, with labelling rules in `docs/benchmark-labelling-guide.md`.
