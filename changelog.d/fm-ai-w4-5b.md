type: changed

C# indexing now follows more calls: through properties and fields declared in other files or projects, typed lambda parameters, and dotted member chains such as `sm.AccountService.Get(id)`. Minimal API lambda handlers get their own block symbol so their calls count toward route reach, and the top-level-statements symbol is now qualified by the project's root namespace (`<RootNamespace>.Program.<Main>$`) so multiple projects no longer collide.
