type: added

Python routes that need a login now record the file and line that refuses a caller without login in `entrypoints.auth_evidence`, covering Django and Flask decorators, Django class-based views and dispatchers, DRF permissions, FastAPI `Depends` logins, and Litestar guards. The `login_proof` label for these routes now points at that line.
