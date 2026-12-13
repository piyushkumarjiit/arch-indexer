type: added

The Python plugin now extracts Django `urlpatterns` (`path`, `re_path`, `url`, and nested `include` prefixes across modules with cycle protection, converter normalization, and `.as_view()` CBV handlers) as `http` entrypoints and emits `cli` entrypoints for Django `BaseCommand.handle` management commands under `*/management/commands/*.py`.
