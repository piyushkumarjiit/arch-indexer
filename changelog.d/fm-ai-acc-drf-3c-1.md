type: added

Django REST Framework views read `protected` also when a permission of the project begins by refusing callers who are not signed in, or when `get_permissions()` only adds permissions to those of the class. Existing indexes need one `--force-full` run to pick up the new results.
