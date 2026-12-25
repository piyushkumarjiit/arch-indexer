type: added

Resolve custom Python login decorators for Flask and Django routes (`PythonReader` in `core/auth_resolver.py`, Flask decorator slicing below the route, Django URL wrappers and strict dispatcher views, and `flask_httpauth` via the shared Class A table), stating `protected` only and removing the `ctfd` login recall waiver. Existing indexes need one `--force-full` run to pick up the new results.
