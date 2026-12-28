type: fixed

C# routes without `[Authorize]` or `[AllowAnonymous]` are now marked `public` only when the
indexer has a complete view of the host startup, fallback/default policies, MVC conventions and
filters, endpoint mapping, controller/base-class attributes, and middleware without any refusal
or unreadable components; otherwise they are marked `not_determined`.
