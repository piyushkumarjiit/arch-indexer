type: fixed

ASP.NET controller routes such as `api/v{version:apiVersion}/[controller]` or `api/v{version}/[controller]` now expand to one route per declared version (for example `/api/v1/orders`), including numeric `[ApiVersion(1.0)]` and `[ApiVersion(1, 0)]` forms. Routes whose version cannot be resolved are marked heuristic and reported as `low_route_coverage` instead of silently appearing as complete.
