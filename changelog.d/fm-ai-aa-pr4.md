type: fixed

`pr-check` now treats C# (`.cs`), .NET project/solution files (`.csproj`, `.sln`, `Directory.Build.props`, `Directory.Packages.props`, `packages.config`), `.proto`, and OpenAPI/Swagger specs (including deleted ones) as architecture-relevant changes instead of short-circuiting with `no_code_changes`. It also includes `coverage_diagnostics` in its JSON report and renders a collapsible `Coverage warnings` section in the Markdown PR comment when a unit reports an unsupported or route-less framework.
