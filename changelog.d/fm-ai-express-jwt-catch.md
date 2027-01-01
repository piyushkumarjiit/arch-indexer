type: fixed

Express routes are no longer shown as `protected` when their guard catches a failed token check, such as a throwing `jwt.verify`, and then calls `next()` anyway, so a caller with an invalid token still reaches the handler. These routes are now reported as `not_determined`.
