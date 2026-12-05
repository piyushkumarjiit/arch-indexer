type: internal

Added `arch_indexer.core.symbol_roles`, a deterministic, language-general classifier that assigns each symbol a role (controller, service, repository, http_client, dto_record, entity, exception, config or other) from decorators, inheritance, entrypoint bindings and naming, with the noise-signal role set exported as a constant.
