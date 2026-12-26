type: added

Django REST Framework views read `protected` also when the project wrote the permission itself, or picks the permissions in `get_permissions()`. Existing indexes need one `--force-full` run to pick up the new results.
