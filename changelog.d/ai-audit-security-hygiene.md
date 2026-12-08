type: added

Recognize FastAPI `SecurityBase` subclasses as security schemes in `auth_symbols_json`, and add advisory `unprotected_mutating_routes` (sibling-based mutating route hygiene) and `potential_secrets` (high-confidence, redacted secret scan) diagnostics to `check-arch --ai-audit`.
