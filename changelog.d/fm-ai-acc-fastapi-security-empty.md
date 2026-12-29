type: fixed

FastAPI routes now require proof that a `Depends`/`Security` dependency actually refuses
anonymous callers (`src/arch_indexer/core/fastapi_login.py`) instead of trusting `Security(...)`,
`auto_error=False` schemes, or unverified helper bodies. Handles scheme subclasses,
`dependency_overrides`, `.dependencies` mutations, signature-hiding decorators, and auth-relevant
`exception_handler` definitions.
