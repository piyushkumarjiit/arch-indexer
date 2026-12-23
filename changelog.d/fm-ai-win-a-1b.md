type: added

ASP.NET Core controller routes now include global route prefixes registered through an `IApplicationModelConvention` (`Conventions.Add`/`Insert`) or a `Use*RoutePrefix(...)` call. Minimal API endpoint-group classes discovered via a `MapGroup` convention over `typeof(Base)` now map their routes under the per-class group prefix, honoring a `RoutePrefix` override.
