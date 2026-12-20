type: fixed

`check-arch --ai-audit` and `query inventory` no longer report C# ASP.NET Core routes as unprotected mutating routes when they explicitly opt out of authentication with `[AllowAnonymous]` or `AllowAnonymous()`, such as two-factor and recovery-code login actions.
