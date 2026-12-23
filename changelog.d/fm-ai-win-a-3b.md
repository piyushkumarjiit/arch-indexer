type: fixed

Protobuf `google.api.http` routes in Go services now link to the concrete server implementation (for example `APIService.ListMemos`) instead of a ConnectRPC adapter or a same-named client method. Go route handlers wrapped in a one-call closure inside a wrapper, calls through multi-level struct fields, and cobra `Run`/`RunE` handlers reached from `Execute()` now resolve, so `query reach` finds more of these paths and answers faster on large repositories.
