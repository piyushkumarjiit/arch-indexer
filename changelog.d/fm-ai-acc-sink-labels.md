type: fixed

Added dual `stores_data` and `leaves_system` properties to cloud file/object stores and message queues (excluding local filesystem)
with a secondary score printed beside the official `external_sinks` score, treated `svc:<name>`
external sinks as unknown-host outside calls in scoring, stopped suppressing non-frontend
`fetch(<variable>)` calls while keeping relative URLs and shadowed `fetch` symbols/parameters
out of external sinks, and attached inline Express handler calls to their synthetic `#L<line>`
symbols.
