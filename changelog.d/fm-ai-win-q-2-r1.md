type: security

`serve` and `debug listen` now reject requests whose `Host` header does not name the local machine or the bound address, blocking DNS-rebinding attacks. The viewer server also sends a restrictive Content-Security-Policy and `nosniff` header, `debug listen` warns when it is bound beyond localhost, and `docs generate` redacts API keys and Bearer tokens from LLM error messages.
