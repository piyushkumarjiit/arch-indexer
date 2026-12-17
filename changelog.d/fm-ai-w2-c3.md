type: added

The architecture graph now shows data stores and external sinks used by C# code through common NuGet packages, including EF Core, Dapper, Npgsql, SqlClient, SQLite, MySQL, StackExchange.Redis, MongoDB.Driver, MassTransit, RabbitMQ.Client, Azure Blob Storage, AWS S3, gRPC, HttpClient, SendGrid and MailKit. Calls through an EF Core `DbContext` subclass are linked to its data store, and generic type names such as `DbSet<Order>` match their package rule.
