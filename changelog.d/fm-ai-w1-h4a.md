type: fixed

FastAPI and Flask router prefixes and Python route paths now resolve when they come from module-level string constants, `+` concatenations or f-strings, or settings, dataclass, and class attribute defaults (such as `settings.API_V1_STR`), so these routes get their full path. The AI audit no longer flags public password-reset and password-recovery routes as unprotected mutating routes.
