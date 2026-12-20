type: fixed

Emit `unsupported_framework` regardless of route count or shared manifest (including `pocketbase` and `django-ninja`), emit `low_route_coverage` when >= 4 strict keyword-matched route files exist and < 25% emit routes, and render `low_route_coverage` and `file_scan_skipped` in `pr-check` markdown output.
