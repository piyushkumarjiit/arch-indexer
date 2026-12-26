type: added

Django REST Framework views read `protected` when DRF's own permission classes always refuse a caller who is not signed in, whether they come from `permission_classes`, a base class or `DEFAULT_PERMISSION_CLASSES`. Existing indexes need one `--force-full` run to pick up the new results.
