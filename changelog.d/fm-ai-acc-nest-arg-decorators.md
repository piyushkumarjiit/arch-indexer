type: fixed

NestJS routes decorated with argument-driven project decorators (`applyDecorators(...)` with literal/default arguments and ternaries), `SetMetadata(...)`, and `AuthGuard('...')` subclasses that read route metadata via `Reflector` are now resolved per route: routes where login is required are marked `protected`, while optional-auth, `@Public()`, or unreadable cases remain `not_determined`. On a real NestJS codebase, route counts moved from 0 protected / 22 public / 761 undecided before to 87 protected / 22 public / 674 undecided after.
