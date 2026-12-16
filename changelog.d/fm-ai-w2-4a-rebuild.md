type: added

Indexing now reads OpenAPI 3.x and Swagger 2.x spec files in your repository and records their operations as HTTP entrypoints, linked to the in-repo server handler when one can be identified. A spec is used only when at least one of its operations matches a server handler or an already-detected route, so specs for client-only or external APIs are skipped. Routes already found in code are not duplicated unless the spec supplies a handler the existing route lacks. An operation is linked only when exactly one handler matches it; ambiguous matches are left unlinked.
