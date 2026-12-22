type: added

Java call graphs now include calls made through method references such as `repo::save`, `this::handle` and `Type::method`, so `query reach` can follow handlers registered that way (for example Vert.x routes). Java call resolution also infers receiver types from `var` locals, lambda parameters, chained calls and per-class fields, which links more calls to the right in-repo method.
