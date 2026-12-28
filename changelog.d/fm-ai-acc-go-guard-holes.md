type: fixed

Fix three Go guard and route-detection holes: stop `router_of`, `group_prefix`, `chain_guards`, and `resolve_chain` from walking past project-defined router methods (`fn_fqs` / `known_fqnames`), require `_go_refuses_strangers` to reject middlewares whose remaining statements contain an `if`, `switch`, or blank-identifier call assignment without a further refusal, and prevent `_detect_http_route` from treating calls on imported package names (e.g. `zap.Any`) as gin/echo/chi routes without a known router receiver.
