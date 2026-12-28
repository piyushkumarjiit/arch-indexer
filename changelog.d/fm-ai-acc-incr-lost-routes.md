type: fixed

An incremental update no longer loses HTTP routes that one Python file registers for another, such as Django admin `get_urls()` routes registered from a different file. After a small edit, the updated index now holds the same routes as a full index.
