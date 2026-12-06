type: added

Spring config keys whose value is an environment placeholder such as `${SVC_URL:}` now bind the service host that the referenced variable points to in Compose or env files, and URL-named keys are recorded even without a literal host. Compose `depends_on` entries and service-to-service `environment:` URLs now add `config`-confidence topology edges to sidecars and data stores. A Compose service whose `container_name` merely starts with the project name (for example `myapp-redis`) is no longer mistaken for the repository's own service, so it now appears as a sidecar.
