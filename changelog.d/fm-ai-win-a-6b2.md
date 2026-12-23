type: fixed

`query reach` now follows more Rust call chains, including calls on trait-bounded generic parameters, through re-exports, turbofish calls, function return types, tuple-struct fields, chained wrappers such as `.as_ref().unwrap()`, and calls inside macros. Bare function calls inside an `impl` block no longer get mistaken for same-named methods, and method calls inside macros no longer show up as free-function calls.
