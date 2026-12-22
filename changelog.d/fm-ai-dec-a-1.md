type: fixed

The benchmark scorer now credits synthetic route handlers for every `#L<n>` line-suffixed symbol format the plugins emit (such as async IIFE, type-method and scoped module handlers), not just `<module>#L<n>`, so measured route accuracy is no longer understated.
