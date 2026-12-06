type: changed

Top flows in the architecture overview and in `describe plan --top-flows` are now picked round-robin across data stores, external sinks, sidecar services and shared resources, so one boundary category no longer crowds out the others. Each `index` run also records how long each indexing phase took, under `phase_timings` in `master-index.json`.
