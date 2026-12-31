type: added

Django REST Framework views read `protected` in more cases: permissions that test `isinstance(request.user, AnonymousUser)` or `request.method in SAFE_METHODS` (read-only methods stay `not_determined`), typed `has_permission()` parameters, project authenticators that subclass `BaseAuthentication` and read the login header, renderer lists extended under `if DEBUG:`, `drf_standardized_errors` with a safe handler class, and project exception handlers that only pass through DRF's own. Existing indexes need one `--force-full` run to pick up the new results.
