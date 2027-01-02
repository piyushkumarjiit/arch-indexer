type: changed

FastAPI and Flask routes can now be shown as `protected` when an app-wide or router-wide check turns away visitors without a login: FastAPI/Starlette middleware, or a Flask `before_request` hook. A middleware that only sometimes refuses, or that cannot be read, now marks its routes `not_determined` instead of `public`. `arch-indexer` is now licensed under the Business Source License 1.1 (`BUSL-1.1`) instead of `FSL-1.1-ALv2`; see the README for the terms.
