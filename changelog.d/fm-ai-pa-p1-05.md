type: fixed

HTTP boundary edges now come only from real request calls on `httpx`, `requests` and the Go `net/http` client types; Go's `http.NewRequest` and `http.NewRequestWithContext` are no longer HTTP boundaries at all. Datastore edges also classify common mutating calls correctly (Redis `HDEL`, `INCR` and `GETDEL`, cache `getAndSet`), while read queries whose names merely contain a write word, such as `countByDeletedFalse`, no longer count as writes.
