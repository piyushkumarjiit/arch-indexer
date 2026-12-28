type: fixed

C# `System.Net.Http.HttpClient` and `IHttpClientFactory.CreateClient()` calls (including
injected fields, primary-constructor parameters, `<ImplicitUsings>enable</ImplicitUsings>`,
`global using` directives, `.csproj` `<Using Include>` items, `Directory.Build.props`
settings, `System.Net.Http.Json` extensions such as `GetFromJsonAsync` / `PostAsJsonAsync`,
sync `HttpClient.Send`, and client `BaseAddress` / constant / literal hosts) now emit
package-qualified references and resolve external HTTP sinks without guessing unknown hosts.
