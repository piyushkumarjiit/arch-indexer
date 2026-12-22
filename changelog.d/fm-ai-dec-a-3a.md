type: fixed

Go HTTP routes are no longer extracted from generated files such as grpc-gateway `.pb.gw.go`, so generated gateway handlers no longer appear as duplicate or spurious routes. A three-argument `Handle(method, pattern, handler)` call is no longer misread as a `net/http` route.
