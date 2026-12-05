type: fixed

An HTTP call is now attributed to a configured host only when its own symbol really uses that host binding, so a module-level URL constant or `@Value` field no longer retargets unrelated functions in the same file. Java record accessor calls (`config.endpoint()`) now appear as calls in the graph, and Maven `src/it` integration-test trees are excluded from architecture output like other test code.
