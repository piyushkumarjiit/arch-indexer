type: fixed

Count Go `net/http.NewRequest` and `net/http.NewRequestWithContext` calls as outside HTTP
calls when proved sent by a resolved `net/http` `Client` (`Do` or `RoundTrip`) in the same
function, returned to a sender, or passed to a helper that sends them, while excluding
`ServeHTTP` dispatches, `httptest`, `_test.go` files, non-`net/http` `NewRequest` functions,
duplicate same-function `Do`/`RoundTrip` edges, and guessed hosts for dynamic URLs.
