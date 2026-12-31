type: fixed

ASP.NET Core controller API-version route substitution now formats `N.0`, `N.0-status`, and numeric literals like `1.10` as `N`, `N-status`, and `1.1` (deduplicating equivalent versions) when the same C# project sets `SubstituteApiVersionInUrl = true` with `SubstitutionFormat` absent or `"VVV"`, and refreshes routes on incremental reindex when the options file changes.
