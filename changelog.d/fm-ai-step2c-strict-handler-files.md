type: fixed

Django URLconf and Django REST Framework router routes are now reported under the file and line that define their view or viewset, and Next.js route handlers wrapped in helper calls such as `export default withAuth(handler)` point at the wrapped handler's own line. `query coverage` now also flags `low_route_coverage` when a framework yielded 1 to 4 routes but the project shows signs of more, with the found count in `route_count`.
