type: fixed

`query reach` and `query flow-trace` now root route-literal handlers at their route block instead of a local variable, so `DELETE /api/accounts/:id` is found from the store call it makes. `query refs` now names a function-valued handler binding (a TypeScript class-field arrow or a Go package-level func variable) as the caller of the calls inside its body, and definitions sharing a line are told apart by the reference column.
