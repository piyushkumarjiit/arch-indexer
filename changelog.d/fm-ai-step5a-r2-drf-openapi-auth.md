type: fixed

- Expanded `_DJANGO_CBV_DEFAULT_VERBS` with the 9 standard DRF generic CBVs and replaced the LIFO stack in `_cbv_class_verbs` with left-to-right MRO traversal respecting literal `http_method_names` restrictions.
- Added `drf_permission_open` (`AUTH_REASON_DRF_PERMISSION_OPEN`) when DRF permissions allow anonymous callers while keeping DRF open views `not_determined`.
- Classified OpenAPI `security: [{}]` as `public` and `security: [{scheme}, {}]` as `optional`.
