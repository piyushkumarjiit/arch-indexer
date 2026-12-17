type: added

`index` now detects C# projects (`.csproj` files, with names taken from `.sln` solutions) and indexes their namespaces, types, records, methods, `using` imports and `implements` relations with the Tier 2 tree-sitter parser.
NuGet package references from `.csproj`, `Directory.Packages.props` and `packages.config` files now appear in `docs/arch/dependencies.json` under the `nuget` ecosystem.
