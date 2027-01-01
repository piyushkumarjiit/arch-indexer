type: added

Django REST Framework views now also recognize `isinstance(request.user, AnonymousUser)`, typed parameters, `SAFE_METHODS` checks (keeping reads `not_determined` and writes `protected`), bare class annotations, `DEFAULT_RENDERER_CLASSES` built with module variables or `if DEBUG:` / `if ... else ...`, `drf_standardized_errors` exception handlers, and direct `BaseAuthentication` subclasses that return `None` when credential headers are absent.
