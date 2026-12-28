type: changed

Read Go authentication guard bodies for `chi`, `net/http`, `echo`, and `gin`—including struct methods, cross-package guards within the same module, `chi` `r.With(mw)`, `net/http` route/server wrappers, and `Authorization` headers copied to a local variable—marking routes `protected` only when every unauthenticated path refuses and returns or aborts before the handler runs.
