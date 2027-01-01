type: fixed

Django REST Framework generic views such as `ListCreateAPIView` and `RetrieveUpdateDestroyAPIView` now report their real HTTP methods, narrowed by a literal `http_method_names` setting. DRF views whose permissions let anonymous callers in now stay `not_determined` with the new reason `drf_permission_open`. OpenAPI operations with `security: [{}]` are now `public`, and operations that mix a scheme with `{}` are `optional`.
