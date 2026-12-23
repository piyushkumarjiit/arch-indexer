type: fixed

C# calls that dispatch through MediatR (`Send`, `Publish`, or `CreateStream` on `IMediator`, `ISender`, or `IPublisher`) now link to the `Handle` method of the matching request, notification, or stream handler. This lets `query reach` follow paths from callers such as controllers into MediatR handlers.
