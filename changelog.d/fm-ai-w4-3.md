type: added

Rust Axum routes are now detected when routers are built in `impl` block methods, in helper functions that take and extend a `Router` parameter, or through turbofish calls such as `get(handler::<T>)`, and route paths may be `const` strings. In a Cargo workspace, nested packages that are not workspace members or path dependencies of a member (such as standalone examples or tools) no longer contribute HTTP routes.
