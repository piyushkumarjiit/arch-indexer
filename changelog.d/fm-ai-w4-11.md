type: fixed

HTTP routes found by both a language plugin and an OpenAPI or Protobuf spec, or by mirrored copies of the same `.proto` files, are now reported once instead of as duplicates, including across units and the repository root. When a spec supplies a handler for a route that was previously reported without one, the handler-less entry is replaced.
