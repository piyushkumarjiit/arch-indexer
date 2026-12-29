type: added

TypeScript value-type call resolution now infers unannotated callback parameters from the
enclosing call signature, agrees-across-returns undeclared function/method/arrow return
types (with `await` unwrapping for `async` functions and recursion kept unknown), `readonly`
field initializers, `Readonly`/`Partial`/`Required`/`NonNullable` utility types, `Pick`
with literal property names (unknown inside multiple `extends`), and conditional expressions
with `null`/`undefined` on one side, while including the bodies of value-returning functions
without a declared return type and `readonly` field initializers in TypeScript `api_hash`.
