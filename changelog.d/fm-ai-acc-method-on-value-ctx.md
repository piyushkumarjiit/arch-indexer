type: added

TypeScript method calls are now also linked when the receiver's type comes from context, such as an unannotated callback parameter, a function or method with no declared return type, a `readonly` field, or a utility type like `Readonly` or `Pick`. Calls whose type is still uncertain stay unlinked. Incremental runs now re-index the files that import a TypeScript file when it changes the body of such a value-returning function or the initializer of an untyped `readonly` class field.
