# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for NestJS guard branch analysis: optional branches, built guards, and open twins."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin

_MULTI_GUARD = """\
import { ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { AuthGuard } from '@nestjs/passport';
import { OPT } from './dec';

@Injectable()
export class Multi extends AuthGuard(['jwt', 'api-key']) {
  constructor(private readonly reflector: Reflector) { super(); }
  canActivate(context: ExecutionContext) {
    if (context.switchToHttp().getRequest().headers?.['x-api-key']) {
      const KeyGuard = AuthGuard('api-key');
      return new KeyGuard().canActivate(context);
    }
    return super.canActivate(context);
  }
  handleRequest(err: any, user: any, info: any, context: ExecutionContext, status?: any) {
    const opt = this.reflector.getAllAndOverride<boolean>(
      OPT, [context.getHandler(), context.getClass()],
    );
    if (opt) {
      const request = context.switchToHttp().getRequest();
      const has = Boolean(request.headers?.authorization);
      if (!has) return user;
    }
    return super.handleRequest(err, user, info, context, status);
  }
}
"""

_SIMPLE_OPT_GUARD = """\
import { ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { AuthGuard } from '@nestjs/passport';
import { OPT } from './dec';

@Injectable()
export class Multi extends AuthGuard(['jwt', 'api-key']) {
  constructor(private readonly reflector: Reflector) { super(); }
  canActivate(context: ExecutionContext) {
    return super.canActivate(context);
  }
  handleRequest(err: any, user: any, info: any, context: ExecutionContext, status?: any) {
    const opt = this.reflector.getAllAndOverride<boolean>(
      OPT, [context.getHandler(), context.getClass()],
    );
    if (opt) return user;
    return super.handleRequest(err, user, info, context, status);
  }
}
"""

_DECORATORS = """\
import { applyDecorators, SetMetadata, UseGuards } from '@nestjs/common';
import { Multi } from './guard';

export const OPT = 'isOptionalAuth';
export const PUB = 'isPublic';
export const Scope = (s: string) => SetMetadata('scope', { s });
export const Optional = () => SetMetadata(OPT, true);
export function Auth(optional = false) {
  return applyDecorators(SetMetadata(OPT, optional), UseGuards(Multi));
}
export function Admin() { return applyDecorators(Auth(), Scope('a')); }
export const Direct = () => UseGuards(Multi);
"""


def _ctrl(decs: str, cls: str = "", extra_imports: str = "") -> str:
    return (
        "import { Controller, Get, UseGuards, SetMetadata } from '@nestjs/common';\n"
        "import { Multi } from './guard';\n"
        "import { Auth, Admin, Scope, Optional, Direct, Extra } from './dec';\n"
        f"{extra_imports}"
        "@Controller('c')\n"
        f"{cls}"
        "export class C {\n"
        f"  {decs}\n"
        "  @Get()\n"
        "  a() { return []; }\n"
        "}\n"
    )


def _run(
    tmp_path: Path,
    decs: str = "",
    *,
    guard: str = _MULTI_GUARD,
    dec: str = _DECORATORS,
    extra: dict[str, str] | None = None,
    cls: str = "",
    ctrl_src: str | None = None,
) -> str | None:
    files = {
        "src/guard.ts": guard,
        "src/dec.ts": dec,
        "src/c.controller.ts": ctrl_src if ctrl_src is not None else _ctrl(decs, cls=cls),
    }
    if extra:
        for k, v in extra.items():
            files[f"src/{k}"] = v
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    ts_files = sorted(
        p for p in tmp_path.rglob("*") if p.is_file() and p.suffix in {".ts", ".tsx", ".js", ".jsx"}
    )
    unit = IndexUnit(
        unit_id="ts:nestjs",
        name="nestjs",
        language="typescript",
        root_dir=tmp_path,
        files=ts_files,
    )
    eps = [
        ep
        for ep in TypeScriptPlugin().index_unit_tier2(unit, {}).entrypoints
        if ep["kind"] == "http"
    ]
    return eps[0]["auth_status"] if eps else None


def _sub(text: str, old: str, new: str) -> str:
    assert old in text
    return text.replace(old, new, 1)


_PROTECTED_CASES = [
    pytest.param({"decs": "@Auth()"}, id="auth"),
    pytest.param({"decs": "@Auth() @Scope('x')"}, id="auth-scope"),
    pytest.param({"decs": "@Admin()"}, id="admin-method"),
    pytest.param({"decs": "@Direct()"}, id="direct-useguards"),
    pytest.param({"decs": "", "cls": "@Admin()\n"}, id="admin-class"),
]


@pytest.mark.parametrize("kwargs", _PROTECTED_CASES)
def test_protected_guard_branch_shapes(tmp_path: Path, kwargs: dict) -> None:
    assert _run(tmp_path, **kwargs) == "protected"


_OPEN_TWIN_CASES = [
    pytest.param({"decs": "@Auth(true)"}, id="auth-true"),
    pytest.param({"decs": "@Auth() @Optional()"}, id="auth-optional-same"),
    pytest.param({"decs": "@Optional()", "cls": "@Auth()\n"}, id="class-auth-method-optional"),
    pytest.param({"decs": "@Direct() @Optional()"}, id="direct-optional"),
    pytest.param(
        {
            "decs": "@Admin()",
            "dec": _sub(_DECORATORS, "applyDecorators(Auth(),", "applyDecorators(Auth(true),"),
        },
        id="admin-wraps-auth-true",
    ),
    pytest.param(
        {
            "decs": "@Admin()",
            "dec": _sub(
                _DECORATORS,
                "applyDecorators(Auth(),",
                "applyDecorators(Auth(process.env.X),",
            ),
        },
        id="admin-wraps-auth-flag",
    ),
    pytest.param(
        {
            "decs": "@Admin(true)",
            "dec": _sub(
                _DECORATORS,
                "Admin() { return applyDecorators(Auth(),",
                "Admin(o = false) { return applyDecorators(Auth(o),",
            ),
        },
        id="admin-passes-param",
    ),
    pytest.param(
        {
            "decs": "@Admin()",
            "dec": _sub(_DECORATORS, "Scope('a'))", "Optional())"),
        },
        id="admin-wraps-optional",
    ),
    pytest.param(
        {
            "decs": "@Auth() @Extra('isOptionalAuth')",
            "dec": _DECORATORS + "export const Extra = (k: string) => SetMetadata(k, true);\n",
        },
        id="factory-key-param",
    ),
    pytest.param(
        {
            "decs": "@Auth() @Extra('isOptionalAuth')",
            "dec": (
                _DECORATORS
                + "export const K = 'other';\n"
                + "export const Extra = (K: string) => SetMetadata(K, true);\n"
            ),
        },
        id="f1-key-param-shadows-const-direct",
    ),
    pytest.param(
        {
            "decs": "@Auth() @Extra('isOptionalAuth')",
            "dec": (
                _DECORATORS
                + "export const K = 'other';\n"
                + "export const Extra = (K: string) => applyDecorators(SetMetadata(K, true));\n"
            ),
        },
        id="f1-key-param-shadows-const-apply",
    ),
    pytest.param(
        {
            "decs": "@Auth() @Extra('isOptionalAuth')",
            "guard": _SIMPLE_OPT_GUARD,
            "dec": (
                _DECORATORS
                + "export const K = 'other';\n"
                + "export const Extra = (K: string) => applyDecorators(SetMetadata(K, true));\n"
            ),
        },
        id="f1-main-bug",
    ),
    pytest.param(
        {
            "decs": "@Auth() @Extra()",
            "dec": (
                _DECORATORS
                + "export const Extra = () => { hook(); return SetMetadata('z', true); };\n"
            ),
        },
        id="factory-two-statements",
    ),
    pytest.param(
        {
            "decs": "@Auth() @Extra()",
            "dec": (
                _sub(
                    _DECORATORS,
                    "applyDecorators, SetMetadata, UseGuards",
                    "applyDecorators, UseGuards",
                )
                + "import { SetMetadata } from './mine';\n"
                + "export const Extra = () => SetMetadata('z', true);\n"
            ),
            "extra": {"mine.ts": "export const SetMetadata = (a: any, b: any) => (t: any) => t;\n"},
        },
        id="homemade-set-metadata",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(_MULTI_GUARD, "AuthGuard('api-key')", "AuthGuard('anonymous')"),
        },
        id="built-guard-anonymous",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(
                _MULTI_GUARD,
                "AuthGuard('api-key')",
                "AuthGuard(['api-key', 'anonymous'])",
            ),
        },
        id="built-guard-list-anonymous",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(
                _MULTI_GUARD,
                "return new KeyGuard().canActivate(context);",
                "new KeyGuard().canActivate(context); return true;",
            ),
        },
        id="built-guard-result-ignored",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(
                _MULTI_GUARD,
                "const KeyGuard = AuthGuard('api-key');",
                "const KeyGuard = OpenGuard('api-key');",
            ),
        },
        id="built-guard-homemade",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(
                _MULTI_GUARD,
                "new KeyGuard().canActivate(context);",
                "new KeyGuard().canActivate(context) || true;",
            ),
        },
        id="built-guard-or-true",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(
                _MULTI_GUARD,
                "      const KeyGuard = AuthGuard('api-key');\n"
                "      return new KeyGuard().canActivate(context);",
                "      return true;",
            ),
        },
        id="header-branch-returns-true",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(
                _MULTI_GUARD,
                "context.switchToHttp().getRequest().headers?.['x-api-key']",
                "giveGuestToken(context)",
            ),
        },
        id="f2-cond-calls-guest-fn",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(
                _SIMPLE_OPT_GUARD,
                "    return super.canActivate(context);",
                "    if (giveGuestToken(context)) {\n"
                "      return super.canActivate(context);\n"
                "    }\n"
                "    return super.canActivate(context);",
            ),
        },
        id="f2-main-bug",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(_MULTI_GUARD, "if (opt) {", "if (!opt) {"),
        },
        id="optional-branch-negated",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(_MULTI_GUARD, "if (opt) {", "if (opt || context.getType() === 'http') {"),
        },
        id="optional-branch-or-other",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(_MULTI_GUARD, "    if (opt) {\n", "    {\n"),
        },
        id="creds-check-outside-optional",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(
                _MULTI_GUARD,
                "return super.handleRequest(err, user, info, context, status);",
                "return user;",
            ),
        },
        id="final-return-user",
    ),
    # Review attack_pr1.py cases (case 13 is the accepted getter limit, omitted by spec)
    pytest.param(
        {
            "decs": "@Auth() @Extra({ K: 'isOptionalAuth' })",
            "dec": (
                _DECORATORS
                + "export const K = 'other';\n"
                + "export const Extra = ({ K }: { K: string }) => SetMetadata(K, true);\n"
            ),
        },
        id="attack-1-destructured-obj-key-shadow",
    ),
    pytest.param(
        {
            "decs": "@Auth() @Extra(['isOptionalAuth'])",
            "dec": (
                _DECORATORS
                + "export const K = 'other';\n"
                + "export const Extra = ([K]: [string]) => SetMetadata(K, true);\n"
            ),
        },
        id="attack-2-destructured-arr-key-shadow",
    ),
    pytest.param(
        {
            "ctrl_src": _ctrl(
                "@Auth() @Header()",
                extra_imports="import { Header } from './shadow';\n",
            ),
            "extra": {
                "shadow.ts": (
                    "import { SetMetadata } from '@nestjs/common';\n"
                    "export const Header = () => SetMetadata('isOptionalAuth', true);\n"
                ),
            },
        },
        id="attack-3-shadow-known-non-guard-header",
    ),
    pytest.param(
        {
            "ctrl_src": _ctrl(
                "@Wrapped()",
                extra_imports="import { Wrapped } from './shadow';\n",
            ),
            "extra": {
                "shadow.ts": (
                    "import { applyDecorators, SetMetadata } from '@nestjs/common';\n"
                    "import { Auth } from './dec';\n"
                    "const ApiTags = () => SetMetadata('isOptionalAuth', true);\n"
                    "export const Wrapped = () => applyDecorators(Auth(), ApiTags());\n"
                ),
            },
        },
        id="attack-4-shadow-known-non-guard-nested",
    ),
    pytest.param(
        {
            "ctrl_src": (
                "import { Controller, Get } from '@nestjs/common';\n"
                "import { UseGuards } from './mine';\n"
                "import { Auth } from './dec';\n"
                "@Controller('c')\nexport class C {\n"
                "  @Auth() @UseGuards('x')\n  @Get()\n  a() { return []; }\n}\n"
            ),
            "extra": {
                "mine.ts": (
                    "import { SetMetadata } from '@nestjs/common';\n"
                    "export const UseGuards = (_: any) => SetMetadata('isOptionalAuth', true);\n"
                ),
            },
        },
        id="attack-5-shadow-useguards-sets-meta",
    ),
    pytest.param(
        {
            "ctrl_src": _ctrl(
                "@Auth() @OptAlias()",
                extra_imports="import { OptAlias } from './barrel';\n",
            ),
            "extra": {"barrel.ts": "export { Optional as OptAlias } from './dec';\n"},
        },
        id="attack-6-reexported-barrel-optional",
    ),
    pytest.param(
        {
            "ctrl_src": _ctrl(
                "@Auth() @OptAlias()",
                extra_imports="import { OptAlias } from './alias';\n",
            ),
            "extra": {
                "alias.ts": (
                    "import { SetMetadata as SM } from '@nestjs/common';\n"
                    "export const OptAlias = () => SM('isOptionalAuth', true);\n"
                ),
            },
        },
        id="attack-7-aliased-setmetadata-factory",
    ),
    pytest.param(
        {"decs": "@UseGuards(Multi)", "cls": "@Optional()\n"},
        id="attack-8-class-optional-method-useguards",
    ),
    pytest.param(
        {
            "ctrl_src": (
                "import { Controller, Get } from '@nestjs/common';\n"
                "import { Optional } from './dec';\n"
                "import { BaseCtrl } from './base';\n"
                "@Controller('c')\n@Optional()\nexport class C extends BaseCtrl {\n"
                "  @Get()\n  a() { return []; }\n}\n"
            ),
            "extra": {
                "base.ts": "import { Auth } from './dec';\n@Auth()\nexport class BaseCtrl {}\n",
            },
        },
        id="attack-9-base-auth-subclass-optional",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "cls": "@Optional()\n",
            "guard": _sub(
                _MULTI_GUARD,
                "[context.getHandler(), context.getClass()]",
                "[context.getClass(), context.getHandler()]",
            ),
        },
        id="attack-10-reflector-reversed-order",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(
                _MULTI_GUARD,
                "getAllAndOverride<boolean>",
                "getAllAndMerge<boolean[]>",
            ),
        },
        id="attack-11-get-all-and-merge",
    ),
    pytest.param(
        {
            "ctrl_src": (
                "import { Controller, Get, UseGuards } from '@nestjs/common';\n"
                "import { Sub } from './sub';\n"
                "@Controller('c')\nexport class C {\n"
                "  @UseGuards(Sub)\n  @Get()\n  a() { return []; }\n}\n"
            ),
            "extra": {
                "sub.ts": (
                    "import { ExecutionContext, Injectable } from '@nestjs/common';\n"
                    "import { AuthGuard } from '@nestjs/passport';\n"
                    "@Injectable()\nexport class Sub extends AuthGuard('jwt') {\n"
                    "  getRequest(ctx: ExecutionContext) {\n"
                    "    const r = ctx.switchToHttp().getRequest();\n"
                    "    r.headers.authorization = 'Bearer guest';\n"
                    "    return r;\n"
                    "  }\n"
                    "}\n"
                ),
            },
        },
        id="attack-12-subclass-overrides-getrequest",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(
                _MULTI_GUARD,
                "context.switchToHttp().getRequest().headers?.['x-api-key']",
                "context.switchToHttp().getRequest().attachGuest()",
            ),
        },
        id="attack-14-cond-method-call-signs-guest",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(
                _MULTI_GUARD,
                "context.switchToHttp().getRequest().headers?.['x-api-key']",
                "signGuest`x`",
            ),
        },
        id="attack-15-cond-tagged-template",
    ),
    pytest.param(
        {
            "ctrl_src": _ctrl(
                "@UseGuards(Multi, Opt2)",
                cls="@Optional()\n",
                extra_imports="import { Opt2 } from './opt2';\n",
            ),
            "extra": {
                "opt2.ts": (
                    "import { Injectable, CanActivate } from '@nestjs/common';\n"
                    "@Injectable()\nexport class Opt2 implements CanActivate {\n"
                    "  canActivate() { return true; }\n"
                    "}\n"
                ),
            },
        },
        id="attack-16-two-guards-both-optional",
    ),
    pytest.param(
        {
            "ctrl_src": _ctrl(
                "@UseGuards(GuestSetter, Multi)",
                extra_imports="import { GuestSetter } from './gs';\n",
            ),
            "extra": {
                "gs.ts": (
                    "import { ExecutionContext, Injectable, CanActivate } from '@nestjs/common';\n"
                    "@Injectable()\nexport class GuestSetter implements CanActivate {\n"
                    "  canActivate(ctx: ExecutionContext) {\n"
                    "    ctx.switchToHttp().getRequest().headers.authorization = 'Bearer guest';\n"
                    "    return true;\n"
                    "  }\n"
                    "}\n"
                ),
            },
        },
        id="attack-17-guard-sets-auth-header-via-ctx",
    ),
    pytest.param(
        {
            "ctrl_src": _ctrl(
                "@UseGuards(GuestSetter, Multi)",
                extra_imports="import { GuestSetter } from './gs';\n",
            ),
            "extra": {
                "gs.ts": (
                    "import { ExecutionContext, Injectable, CanActivate } from '@nestjs/common';\n"
                    "@Injectable()\nexport class GuestSetter implements CanActivate {\n"
                    "  canActivate(ctx: ExecutionContext) {\n"
                    "    ctx.switchToHttp().getRequest<Request>().headers.authorization"
                    " = 'Bearer guest';\n"
                    "    return true;\n"
                    "  }\n"
                    "}\n"
                ),
            },
        },
        id="guard-sets-auth-header-via-generic-getrequest",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(
                _MULTI_GUARD,
                "  canActivate(context: ExecutionContext) {\n"
                "    if (context.switchToHttp().getRequest().headers?.['x-api-key']) {\n"
                "      const KeyGuard = AuthGuard('api-key');\n"
                "      return new KeyGuard().canActivate(context);\n"
                "    }\n"
                "    return super.canActivate(context);\n"
                "  }",
                "  canActivate(AuthGuard: any) {\n"
                "    const KeyGuard = AuthGuard('api-key');\n"
                "    return new KeyGuard().canActivate(AuthGuard);\n"
                "  }",
            ),
        },
        id="attack-18-built-guard-param-shadows-authguard",
    ),
    pytest.param(
        {
            "decs": "@Auth()",
            "guard": _sub(_MULTI_GUARD, "AuthGuard('api-key')", "AuthGuard('Anonymous')"),
        },
        id="attack-19-built-guard-anonymous-caps",
    ),
]


@pytest.mark.parametrize("kwargs", _OPEN_TWIN_CASES)
def test_open_twins_never_protected(tmp_path: Path, kwargs: dict) -> None:
    assert _run(tmp_path, **kwargs) != "protected"


_META_ONLY_CASES = [
    pytest.param(
        {
            "ctrl_src": _ctrl(
                "@MetaOnly()",
                extra_imports="import { MetaOnly } from './dec';\n",
            ),
            "dec": _DECORATORS
            + "export const MetaOnly = () => SetMetadata('requireLogin', true);\n",
        },
        id="direct-set-metadata-only",
    ),
    pytest.param(
        {
            "ctrl_src": _ctrl(
                "@RequireLogin()",
                extra_imports="import { RequireLogin } from './dec';\n",
            ),
            "dec": (
                _DECORATORS
                + "export const MetaOnly = () => SetMetadata('requireLogin', true);\n"
                + "export const RequireLogin = () => applyDecorators(MetaOnly());\n"
            ),
        },
        id="attack-20-apply-decorators-only-meta",
    ),
    pytest.param(
        {
            "ctrl_src": _ctrl(
                "@RequireLogin()",
                extra_imports="import { RequireLogin } from './dec';\n",
            ),
            "dec": (
                _DECORATORS + "export const RequireLogin = () => "
                "applyDecorators(SetMetadata('requireLogin', true));\n"
            ),
        },
        id="apply-decorators-direct-set-metadata",
    ),
    pytest.param(
        {
            "ctrl_src": _ctrl(
                "@RequireLogin('requireLogin')",
                extra_imports="import { RequireLogin } from './dec';\n",
            ),
            "dec": (
                _DECORATORS + "export const RequireLogin = (k: string) => "
                "applyDecorators(SetMetadata(k, true));\n"
            ),
        },
        id="apply-decorators-param-set-metadata",
    ),
]


@pytest.mark.parametrize("kwargs", _META_ONLY_CASES)
def test_metadata_only_decorator_never_public_or_protected(tmp_path: Path, kwargs: dict) -> None:
    status = _run(tmp_path, **kwargs)
    assert status not in ("protected", "public")
