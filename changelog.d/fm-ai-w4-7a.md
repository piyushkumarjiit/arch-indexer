type: added

Rust call graphs now resolve `crate::`, `super::` and `self::` paths and workspace crate names, and look through wrapper types such as `State`, `Arc`, `Box`, `Option` and `dyn Trait` (including struct fields and calls after `.lock()`, `.clone()` or `.await`), so `query reach` links more calls to the right in-repo method. Loco `QueueProvider` implementations are now indexed as job entrypoints.
