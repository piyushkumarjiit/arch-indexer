type: fixed

Go routes built through a project's own router method, such as its own `Group`, are no longer shown as protected by login middleware that this method may drop; they keep the method's literal path and are marked partial with an undecided login status. A Go login middleware no longer counts as protecting a route when, after refusing a missing header, it runs further checks whose failure it visibly ignores. Log field calls such as `zap.Any(...)` are no longer listed as Go routes.
