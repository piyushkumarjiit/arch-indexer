type: fixed

Indexing a Rust project whose Cargo workspace lists the root itself (`"."`) as a member no longer crashes during language detection, so repositories such as ripgrep now index normally.
