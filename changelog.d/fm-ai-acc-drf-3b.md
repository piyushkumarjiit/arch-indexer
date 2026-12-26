type: added

Django REST Framework views read `protected` also when they are functions (`@api_view`), combine permissions with `&`, `|` or `~`, or override methods such as `dispatch()` and `handle_exception()` in a way that keeps DRF's refusal. Existing indexes need one `--force-full` run to pick up the new results.
