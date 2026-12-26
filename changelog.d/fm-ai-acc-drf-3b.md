type: added

Django REST Framework views read `protected` also when they are functions (`@api_view`), combine permissions with `&`, `|` or `~`, or belong to a project whose exception handler only hands over to DRF's own. Existing indexes need one `--force-full` run to pick up the new results.
