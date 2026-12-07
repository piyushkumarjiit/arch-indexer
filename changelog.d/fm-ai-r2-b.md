type: changed

The MCP `refs` tool now includes polymorphic callers by default: calls made through an interface or base method are listed for the implementations they can dispatch to, marked with `edge_kind: "dispatch"`. Pass `via_dispatch: false` to get only direct references.
