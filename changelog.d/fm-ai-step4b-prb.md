type: fixed

Django REST Framework routes registered on a custom `SimpleRouter` or `DefaultRouter` subclass, including its own `routes` list, are now detected. Router prefixes written as f-strings of module-level string constants are now resolved instead of dropped. Existing indexes need one `--force-full` run to pick up the new routes.
