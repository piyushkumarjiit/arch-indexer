type: fixed

Python plain (bare) decorators such as `@admins_only` and `@module.dec` now record call references and call edges from the enclosing symbol to the resolved project decorator function or class, matching decorators with brackets while skipping uncertain bindings (enclosing parameters/locals, file rebindings, conflicting imports), builtin descriptors (`@property`, `@x.setter`, `@staticmethod`, `@classmethod`), and outside libraries.
