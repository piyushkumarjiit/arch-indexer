type: fixed

HTTP boundary edges now come only from real request calls on `httpx`, `requests` and the Go `net/http` client types; Go's `http.NewRequest` and `http.NewRequestWithContext` are no longer HTTP boundaries at all. Datastore edges also classify common mutating calls correctly: Redis commands such as `HDEL`, `INCR` and `GETDEL`, and cache calls such as `getAndSet`, now count as writes instead of reads.
