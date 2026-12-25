type: fixed

Express login guards that test a value built from the user, such as `if (!String(req.user)) return res.status(401).end()`, no longer mark a route `protected` when an anonymous caller still gets through. Those routes are now reported as `not_determined`. Existing indexes need one `index --force-full` run to pick up the corrected results.
