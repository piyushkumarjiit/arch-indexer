type: fixed

Express routes whose guard swallows a failed login lookup, such as `const user = await getUser(req).catch(() => null)`, are no longer shown as `protected` when an anonymous caller still reaches the handler.
