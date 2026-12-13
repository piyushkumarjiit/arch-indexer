type: fix

Resolve FastAPI `include_router` / `APIRouter` and Flask `register_blueprint` prefixes from module-level string constants, simple string concatenation/f-strings, and `BaseSettings`/dataclass/class attribute defaults, and allowlist public password-reset/recovery routes in `ai_audit`.
