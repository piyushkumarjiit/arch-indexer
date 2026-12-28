type: fixed

Go routes registered through a router group, subrouter or `http.StripPrefix` mount, including routers passed to another function, file or package, are now reported with their full path for gin, echo, chi, gorilla/mux and net/http. Middleware added to a parent router now counts toward the login status of the routes below it. A route whose path beginning cannot be read is marked with partial confidence and an undetermined login status, and is flagged in `query entrypoints`, `query inventory` and `export openapi` output.
