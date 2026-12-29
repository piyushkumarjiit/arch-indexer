type: fixed

Calls on a Python `self.<attr>` that any method of its class assigns a value of another type, or one that cannot be read, are no longer linked to the type it was first given; the attribute's type becomes unknown. FastAPI routes whose `Annotated` dependency alias is rebound in an enclosing function now read `not_determined` instead of `public`.
