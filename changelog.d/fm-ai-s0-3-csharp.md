type: fixed

C# ASP.NET controller indexing now expands `{version:apiVersion}` route tokens from `[ApiVersion]`, `[MapToApiVersion]`, and `[ApiVersionNeutral]` attributes. `check-arch` now exempts Entity Framework migration modules from dead-module reports only when every `.cs` file in the module proves migration evidence (`: Migration`, `: ModelSnapshot`, or `[Migration(...)]`).
