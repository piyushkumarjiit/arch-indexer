type: fixed

The `reach` MCP tool now links a class-based view method such as `StripeWebhookView.post` or a viewset `create` to the HTTP route declared on its class when the route's method matches. When no HTTP route reaches the target, `reach(format="compact")` now lists the reached callers (or callees) with their call chains instead of just saying that no route was found.
