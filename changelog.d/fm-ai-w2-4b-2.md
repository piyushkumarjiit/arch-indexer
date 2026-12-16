type: added

Indexing now emits `POST /<package>.<Service>/<Method>` HTTP entrypoints for ConnectRPC and gRPC `.proto` services gated on non-test server registration (`New<Service>Handler`, `Register<Service>Handler`, `Register<Service>Server`, `add_<Service>Servicer_to_server`), with handler symbol linking that excludes generated files, mocks, `Unimplemented*`, and `*Client` stubs.
