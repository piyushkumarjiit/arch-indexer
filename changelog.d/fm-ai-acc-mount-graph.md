type: internal

Adds `core/mount_graph.py`, a pure, language-agnostic router mount and ordered-guard composition graph supporting multi-parent paths, registration-order guards, escaping child guards, unknown-prefix tracking, cycle termination, path capping, and deterministic output ordering; framework plugins are not yet wired to it, so user-visible route outputs are unchanged.
