type: added

Django REST Framework views now also support project passthrough `EXCEPTION_HANDLER` functions (with optional safe exception-mapping helpers into DRF's `exception_handler` and `response.data` formatting) and `get_permissions()` overrides branching on `self.request.method` or `self.action`.
