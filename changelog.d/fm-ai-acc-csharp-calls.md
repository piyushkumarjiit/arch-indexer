type: fixed

C# `System.Net.Http.HttpClient` and `IHttpClientFactory.CreateClient()` calls (including
injected fields, primary-constructor parameters, `<ImplicitUsings>enable</ImplicitUsings>`
projects, and client `BaseAddress` / constant / literal hosts) now emit package-qualified
references and resolve external HTTP sinks without guessing unknown hosts.
