type: added

`check-arch` now summarises each dependency-cycle group (strongly connected component) once in a new `sccs` report section, and callback `registers` edges no longer create false module cycles. New `--fail-on all|rules|sccs|none` and `--advisory` options let CI choose which violations produce exit code `3`.
