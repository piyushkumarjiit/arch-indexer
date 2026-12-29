type: fixed

Python `self.<attr>` types from `__init__` and FastAPI dependency aliases rebound in an enclosing function now become unknown / `not_determined` instead of keeping stale links or guessing `public`. A reassignment in a method other than `__init__` is not carried to the other methods.
