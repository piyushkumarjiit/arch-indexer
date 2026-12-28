type: feature

Feeds Go router creation, group/subrouter/StripPrefix mounts, cross-function/cross-package router parameters (gin, echo, chi, gorilla/mux, net/http), and ordered middleware guards into `core/mount_graph.py`. Marks routes with unreadable prefixes or untraced struct-field routers as `confidence="partial"` and `auth_status="not_determined"`, and surfaces unknown-beginning notices in route list, inventory, and OpenAPI exports.
