type: fixed

NestJS guard analysis now resolves multi-statement optional-auth branches gated on metadata variables, built-guard delegation (`const G = AuthGuard('...'); return new G().canActivate(ctx)`), direct `SetMetadata`/`UseGuards` decorator factories, and nested project decorators inside `applyDecorators(...)`, while fixing false `protected` cases on shadowed `SetMetadata` key parameters, guest-signing condition calls, shadowed `UseGuards`/non-guard decorators, and preventing metadata-only decorators from being marked `public`.
