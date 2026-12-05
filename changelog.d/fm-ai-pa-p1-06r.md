type: added

Calls made through a typed variable or parameter now appear as data-store and external-sink edges in the architecture graph for Python, TypeScript and JavaScript, so a client introduced by a type annotation, a constructor or factory call, or a `with` binding is no longer missed. Untyped receivers and calls whose type cannot be resolved in the same file behave exactly as before.
