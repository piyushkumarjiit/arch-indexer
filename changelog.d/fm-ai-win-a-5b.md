type: fixed

`query reach` now follows more C# call chains, including calls through fields and properties assigned from constructor-injected dependencies, extension methods called from `Program.cs` top-level statements, and calls on values returned by `Task<T>` or `ValueTask<T>` methods. Extension methods are only linked when the receiver type is compatible, which avoids false paths between unrelated types.
