type: added

Django routes now keep their prefixes through nested `include()` and `URLResolver` chains across modules, and class-based views, Django REST Framework ViewSets and routers, Django Ninja APIs and `ModelAdmin.get_urls()` produce routes with concrete HTTP verbs. aiohttp `app.router.add_*` routes are extracted with their `add_subapp` prefixes. `coverage` no longer reports aiohttp or django-ninja as `unsupported_framework`.
