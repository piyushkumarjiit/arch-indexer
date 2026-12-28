type: fixed

Excluded .NET test projects (`*.Test`, `*.Tests`, `*.UnitTests`, `*.IntegrationTests`,
`<IsTestProject>true</IsTestProject>`, and `Microsoft.NET.Test.Sdk` references) from
architecture scope while keeping production `*Test.cs` files outside test projects in scope, and
guarded URL host extraction so header values, namespaces, licence/documentation links, comments,
and non-call string literals no longer emit false `ext:host:*` outside-service findings.
