# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for NestJS argument-driven decorators, route metadata, and Reflector-aware guards."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin

_SWETRIX_GUARD = (
    "import { ExecutionContext, Injectable } from '@nestjs/common';\n"
    "import { Reflector } from '@nestjs/core';\n"
    "import { AuthGuard } from '@nestjs/passport';\n"
    "import { IS_OPTIONAL_AUTH_KEY, IS_PUBLIC_KEY } from './constants';\n"
    "@Injectable()\n"
    "export class JwtAccessTokenGuard extends AuthGuard('jwt-access-token') {\n"
    "  constructor(private readonly reflector: Reflector) { super(); }\n"
    "  canActivate(context: ExecutionContext) {\n"
    "    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [\n"
    "      context.getHandler(),\n"
    "      context.getClass(),\n"
    "    ]);\n"
    "    if (isPublic) return true;\n"
    "    return super.canActivate(context);\n"
    "  }\n"
    "  handleRequest(err: any, user: any, info: any, context: ExecutionContext, status: any) {\n"
    "    const isOptionalAuth = this.reflector.getAllAndOverride<boolean>(\n"
    "      IS_OPTIONAL_AUTH_KEY,\n"
    "      [context.getHandler(), context.getClass()],\n"
    "    );\n"
    "    if (isOptionalAuth) return user;\n"
    "    return super.handleRequest(err, user, info, context, status);\n"
    "  }\n"
    "}\n"
)

_API_KEY_GUARD = (
    "import { Injectable } from '@nestjs/common';\n"
    "import { AuthGuard } from '@nestjs/passport';\n"
    "@Injectable()\n"
    "export class ApiKeyGuard extends AuthGuard('api-key') {}\n"
)

_CONSTANTS = (
    "export const IS_PUBLIC_KEY = 'isPublic';\n"
    "export const IS_OPTIONAL_AUTH_KEY = 'isOptionalAuth';\n"
)

_AUTH_DECORATOR = (
    "import { applyDecorators, SetMetadata, UseGuards } from '@nestjs/common';\n"
    "import { IS_OPTIONAL_AUTH_KEY, IS_PUBLIC_KEY } from './constants';\n"
    "import { JwtAccessTokenGuard } from './jwt.guard';\n"
    "import { ApiKeyGuard } from './api-key.guard';\n"
    "export class UnprovenGuard {}\n"
    "export function Auth(isApiKeyAuth = false, isOptionalAuth = false) {\n"
    "  return applyDecorators(\n"
    "    SetMetadata(IS_OPTIONAL_AUTH_KEY, isOptionalAuth),\n"
    "    isApiKeyAuth\n"
    "      ? UseGuards(ApiKeyGuard, UnprovenGuard)\n"
    "      : UseGuards(JwtAccessTokenGuard, UnprovenGuard),\n"
    "  );\n"
    "}\n"
    "export function Public() {\n"
    "  return applyDecorators(SetMetadata(IS_PUBLIC_KEY, true));\n"
    "}\n"
)


def _index(tmp_path: Path, files: dict[str, str]) -> list[dict]:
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
    res = TypeScriptPlugin().index_unit_tier2(unit, {})
    return [ep for ep in res.entrypoints if ep["kind"] == "http"]


def _base_files(controller_code: str) -> dict[str, str]:
    return {
        "src/constants.ts": _CONSTANTS,
        "src/jwt.guard.ts": _SWETRIX_GUARD,
        "src/api-key.guard.ts": _API_KEY_GUARD,
        "src/auth.decorator.ts": _AUTH_DECORATOR,
        "src/cats.controller.ts": controller_code,
    }


def test_auth_decorator_literal_and_default_arguments_protected(tmp_path: Path) -> None:
    ctrl = (
        "import { Controller, Get } from '@nestjs/common';\n"
        "import { Auth } from './auth.decorator';\n"
        "@Controller('cats')\n"
        "export class CatsController {\n"
        "  @Auth()\n"
        "  @Get('default')\n"
        "  defaultAuth() { return []; }\n"
        "\n"
        "  @Auth(false)\n"
        "  @Get('explicit-false')\n"
        "  explicitFalse() { return []; }\n"
        "\n"
        "  @Auth(true)\n"
        "  @Get('api-key')\n"
        "  apiKey() { return []; }\n"
        "}\n"
    )
    eps = _index(tmp_path, _base_files(ctrl))
    by_path = {ep["route_or_trigger"]: ep["auth_status"] for ep in eps}
    assert by_path == {
        "/cats/default": "protected",
        "/cats/explicit-false": "protected",
        "/cats/api-key": "protected",
    }


def test_class_auth_with_method_public_override(tmp_path: Path) -> None:
    ctrl = (
        "import { Controller, Get } from '@nestjs/common';\n"
        "import { Auth, Public } from './auth.decorator';\n"
        "@Controller('cats')\n"
        "@Auth()\n"
        "export class CatsController {\n"
        "  @Get('secret')\n"
        "  secret() { return []; }\n"
        "\n"
        "  @Public()\n"
        "  @Get('open')\n"
        "  open() { return []; }\n"
        "}\n"
    )
    eps = _index(tmp_path, _base_files(ctrl))
    by_path = {ep["route_or_trigger"]: ep["auth_status"] for ep in eps}
    assert by_path["/cats/secret"] == "protected"
    assert by_path["/cats/open"] != "protected"


def test_open_twins_never_protected(tmp_path: Path) -> None:
    # 1. @Auth(false, true): optional auth
    eps = _index(
        tmp_path / "optional",
        _base_files(
            "import { Controller, Get } from '@nestjs/common';\n"
            "import { Auth } from './auth.decorator';\n"
            "@Controller('cats')\n"
            "export class CatsController {\n"
            "  @Auth(false, true)\n"
            "  @Get('opt')\n"
            "  opt() { return []; }\n"
            "}\n"
        ),
    )
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    # 2. @Auth(flag): variable argument
    eps = _index(
        tmp_path / "var_arg",
        _base_files(
            "import { Controller, Get } from '@nestjs/common';\n"
            "import { Auth } from './auth.decorator';\n"
            "const flag = false;\n"
            "@Controller('cats')\n"
            "export class CatsController {\n"
            "  @Auth(flag)\n"
            "  @Get('var')\n"
            "  varArg() { return []; }\n"
            "}\n"
        ),
    )
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    # 3. @Auth(...args): spread argument
    eps = _index(
        tmp_path / "spread_arg",
        _base_files(
            "import { Controller, Get } from '@nestjs/common';\n"
            "import { Auth } from './auth.decorator';\n"
            "const args: any[] = [false, false];\n"
            "@Controller('cats')\n"
            "export class CatsController {\n"
            "  @Auth(...args)\n"
            "  @Get('spread')\n"
            "  spreadArg() { return []; }\n"
            "}\n"
        ),
    )
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    # 4. Ternary with sides swapped (!isApiKeyAuth or swapped branches)
    swapped_files = _base_files(
        "import { Controller, Get } from '@nestjs/common';\n"
        "import { Auth } from './auth.decorator';\n"
        "@Controller('cats')\n"
        "export class CatsController {\n"
        "  @Auth()\n"
        "  @Get('swapped')\n"
        "  swapped() { return []; }\n"
        "}\n"
    )
    swapped_files["src/auth.decorator.ts"] = swapped_files["src/auth.decorator.ts"].replace(
        "    isApiKeyAuth\n"
        "      ? UseGuards(ApiKeyGuard, UnprovenGuard)\n"
        "      : UseGuards(JwtAccessTokenGuard, UnprovenGuard),\n",
        "    !isApiKeyAuth\n"
        "      ? UseGuards(UnprovenGuard)\n"
        "      : UseGuards(JwtAccessTokenGuard, UnprovenGuard),\n",
    )
    eps = _index(tmp_path / "swapped", swapped_files)
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    # 5. isPublic metadata set on the class
    eps = _index(
        tmp_path / "class_public",
        _base_files(
            "import { Controller, Get, SetMetadata } from '@nestjs/common';\n"
            "import { IS_PUBLIC_KEY } from './constants';\n"
            "import { Auth } from './auth.decorator';\n"
            "@Controller('cats')\n"
            "@SetMetadata(IS_PUBLIC_KEY, true)\n"
            "export class CatsController {\n"
            "  @Auth()\n"
            "  @Get('open')\n"
            "  open() { return []; }\n"
            "}\n"
        ),
    )
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    # 6. KEY constants with different names but the same text
    diff_name_files = _base_files(
        "import { Controller, Get, SetMetadata } from '@nestjs/common';\n"
        "import { Auth } from './auth.decorator';\n"
        "const ROUTE_PUBLIC_KEY = 'isPublic';\n"
        "@Controller('cats')\n"
        "export class CatsController {\n"
        "  @Auth()\n"
        "  @SetMetadata(ROUTE_PUBLIC_KEY, true)\n"
        "  @Get('open')\n"
        "  open() { return []; }\n"
        "}\n"
    )
    eps = _index(tmp_path / "diff_key_name", diff_name_files)
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    # 7. An unreadable extra decorator on the route
    eps = _index(
        tmp_path / "extra_unknown",
        _base_files(
            "import { Controller, Get } from '@nestjs/common';\n"
            "import { Auth } from './auth.decorator';\n"
            "declare const ExtraDec: () => MethodDecorator;\n"
            "@Controller('cats')\n"
            "export class CatsController {\n"
            "  @Auth()\n"
            "  @ExtraDec()\n"
            "  @Get('open')\n"
            "  open() { return []; }\n"
            "}\n"
        ),
    )
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    # 8. A guard whose handleRequest returns user always
    always_user_files = _base_files(
        "import { Controller, Get } from '@nestjs/common';\n"
        "import { Auth } from './auth.decorator';\n"
        "@Controller('cats')\n"
        "export class CatsController {\n"
        "  @Auth()\n"
        "  @Get('open')\n"
        "  open() { return []; }\n"
        "}\n"
    )
    always_user_files["src/jwt.guard.ts"] = (
        "import { Injectable } from '@nestjs/common';\n"
        "import { AuthGuard } from '@nestjs/passport';\n"
        "@Injectable()\n"
        "export class JwtAccessTokenGuard extends AuthGuard('jwt-access-token') {\n"
        "  handleRequest(_err: any, user: any) {\n"
        "    return user;\n"
        "  }\n"
        "}\n"
    )
    eps = _index(tmp_path / "always_user", always_user_files)
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    # 9. A reflector that is not Nest's
    fake_reflector_files = _base_files(
        "import { Controller, Get } from '@nestjs/common';\n"
        "import { Auth } from './auth.decorator';\n"
        "@Controller('cats')\n"
        "export class CatsController {\n"
        "  @Auth()\n"
        "  @Get('open')\n"
        "  open() { return []; }\n"
        "}\n"
    )
    fake_reflector_files["src/jwt.guard.ts"] = _SWETRIX_GUARD.replace(
        "import { Reflector } from '@nestjs/core';\n",
        "class Reflector { getAllAndOverride(_k: string, _t: any[]) { return false; } }\n",
    )
    eps = _index(tmp_path / "fake_reflector", fake_reflector_files)
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"


def test_base_controller_public_metadata_inherited_with_subclass_guard(tmp_path: Path) -> None:
    files = _base_files(
        "import { Controller, Get } from '@nestjs/common';\n"
        "import { Auth } from './auth.decorator';\n"
        "import { BaseController } from './base.controller';\n"
        "@Controller('cats')\n"
        "@Auth()\n"
        "export class CatsController extends BaseController {\n"
        "  @Get('open')\n"
        "  open() { return []; }\n"
        "}\n"
    )
    files["src/base.controller.ts"] = (
        "import { SetMetadata } from '@nestjs/common';\n"
        "import { IS_PUBLIC_KEY } from './constants';\n"
        "@SetMetadata(IS_PUBLIC_KEY, true)\n"
        "export class BaseController {}\n"
    )
    eps = _index(tmp_path / "direct_base", files)
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    chain_files = _base_files(
        "import { Controller, Get } from '@nestjs/common';\n"
        "import { ParentController } from './parent.controller';\n"
        "@Controller('cats')\n"
        "export class CatsController extends ParentController {\n"
        "  @Get('open')\n"
        "  open() { return []; }\n"
        "}\n"
    )
    chain_files["src/parent.controller.ts"] = (
        "import { Auth } from './auth.decorator';\n"
        "import { GrandParentController } from './grandparent.controller';\n"
        "@Auth()\n"
        "export class ParentController extends GrandParentController {}\n"
    )
    chain_files["src/grandparent.controller.ts"] = (
        "import { SetMetadata } from '@nestjs/common';\n"
        "import { IS_PUBLIC_KEY } from './constants';\n"
        "@SetMetadata(IS_PUBLIC_KEY, true)\n"
        "export class GrandParentController {}\n"
    )
    eps = _index(tmp_path / "multi_base", chain_files)
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"


def test_barrel_star_ignores_unexported_and_prefers_own_export(tmp_path: Path) -> None:
    star_files = _base_files(
        "import { Controller, Get, SetMetadata } from '@nestjs/common';\n"
        "import { Auth } from './auth.decorator';\n"
        "@Controller('cats')\n"
        "export class CatsController {\n"
        "  @Auth()\n"
        "  @SetMetadata('isPublic', true)\n"
        "  @Get('open')\n"
        "  open() { return []; }\n"
        "}\n"
    )
    del star_files["src/constants.ts"]
    star_files["src/constants/index.ts"] = "export * from './a';\nexport * from './b';\n"
    star_files["src/constants/a.ts"] = "const IS_PUBLIC_KEY = 'other';\n"
    star_files["src/constants/b.ts"] = "export const IS_PUBLIC_KEY = 'isPublic';\n"
    eps = _index(tmp_path / "star_unexported", star_files)
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    own_files = _base_files(
        "import { Controller, Get, SetMetadata } from '@nestjs/common';\n"
        "import { Auth } from './auth.decorator';\n"
        "@Controller('cats')\n"
        "export class CatsController {\n"
        "  @Auth()\n"
        "  @SetMetadata('isPublic', true)\n"
        "  @Get('open')\n"
        "  open() { return []; }\n"
        "}\n"
    )
    del own_files["src/constants.ts"]
    own_files["src/constants/index.ts"] = (
        "export const IS_PUBLIC_KEY = 'isPublic';\nexport * from './legacy';\n"
    )
    own_files["src/constants/legacy.ts"] = "export const IS_PUBLIC_KEY = 'legacy';\n"
    eps = _index(tmp_path / "barrel_own", own_files)
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"


def test_passport_guard_if_block_const_does_not_shadow_outer_meta_var(tmp_path: Path) -> None:
    files = _base_files(
        "import { Controller, Get, SetMetadata } from '@nestjs/common';\n"
        "import { IS_PUBLIC_KEY } from './constants';\n"
        "import { Auth } from './auth.decorator';\n"
        "@Controller('cats')\n"
        "export class CatsController {\n"
        "  @Auth()\n"
        "  @SetMetadata(IS_PUBLIC_KEY, true)\n"
        "  @Get('open')\n"
        "  open() { return []; }\n"
        "}\n"
    )
    files["src/jwt.guard.ts"] = (
        "import { ExecutionContext, Injectable } from '@nestjs/common';\n"
        "import { Reflector } from '@nestjs/core';\n"
        "import { AuthGuard } from '@nestjs/passport';\n"
        "import { IS_PUBLIC_KEY } from './constants';\n"
        "const OTHER_KEY = 'otherKey';\n"
        "@Injectable()\n"
        "export class JwtAccessTokenGuard extends AuthGuard('jwt-access-token') {\n"
        "  constructor(private readonly reflector: Reflector) { super(); }\n"
        "  canActivate(context: ExecutionContext) {\n"
        "    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [\n"
        "      context.getHandler(),\n"
        "      context.getClass(),\n"
        "    ]);\n"
        "    if (context.getType() !== 'http') {\n"
        "      const isPublic = this.reflector.getAllAndOverride<boolean>(OTHER_KEY, [\n"
        "        context.getHandler(),\n"
        "        context.getClass(),\n"
        "      ]);\n"
        "      throw new Error('non-http');\n"
        "    }\n"
        "    if (isPublic) return true;\n"
        "    return super.canActivate(context);\n"
        "  }\n"
        "}\n"
    )
    eps = _index(tmp_path / "block_scope", files)
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"


def test_passport_guard_that_reassigns_its_values_is_not_proof(tmp_path: Path) -> None:
    files = _base_files(
        "import { Controller, Get } from '@nestjs/common';\n"
        "import { Auth } from './auth.decorator';\n"
        "@Controller('cats')\n"
        "export class CatsController {\n"
        "  @Auth()\n"
        "  @Get('open')\n"
        "  open() { return []; }\n"
        "}\n"
    )
    files["src/jwt.guard.ts"] = _SWETRIX_GUARD.replace(
        "    if (isOptionalAuth) return user;\n",
        "    if ((user = { id: 0 }) && err) throw err;\n    if (isOptionalAuth) return user;\n",
    )
    eps = _index(tmp_path / "reassign", files)
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"
