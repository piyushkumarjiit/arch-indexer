type: fixed

Litestar route and controller `guards=[...]` and `litestar_security` `opt={"auth": ...}` policies are now verified by reading the guard code (`src/arch_indexer/core/litestar_logins.py`) instead of trusting guard names, leaving unproven, `try`-based, mutated, guest-middleware, or exception-handler-overridden routes as `not_determined`/`unresolved_guard`.
