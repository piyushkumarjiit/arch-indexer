type: fixed

Route-literal HTTP entrypoints in files that are only imported by a server now require the path comparison to read the request object (such as `req.url`) or to sit in a function the server's handlers call, so unrelated path checks are no longer reported as routes.
