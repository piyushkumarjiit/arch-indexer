type: fixed

More NestJS routes are now shown as protected. This covers login guards that have a separate branch for optional login or API keys, guards that pass the check on to a Passport `AuthGuard`, and login decorators built from other project decorators. Some open routes that were wrongly shown as protected are no longer shown that way.
