type: fixed

Python functions and classes that use a project decorator without brackets, such as `@admins_only` or `@auth.admins_only`, are now linked to that decorator, so asking what depends on it no longer misses them. Decorators that cannot be pinned to one project definition, built-in ones such as `@property` and `@staticmethod`, and decorators from outside libraries are still left unlinked.
