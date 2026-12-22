type: added

Django function-based views now get their HTTP methods from `@require_GET`, `@require_POST`, `@require_safe` and `@require_http_methods` (as decorators or URLconf wrappers) or from `request.method` checks in the view body, instead of being reported as `ANY`.
