type: fixed

NestJS routes are now shown as login-protected when the login guard uses its own private helper methods, is bundled into a project decorator built with `applyDecorators`, or is placed on a base controller that the route's controller extends. Routes whose guard still cannot be read stay "not determined" and are never shown as protected.
