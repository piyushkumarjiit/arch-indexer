# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for NestJS guard shapes: helper methods, project decorators, and base controllers."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin

_JWT_GUARD = (
    "import { Injectable } from '@nestjs/common';\n"
    "import { AuthGuard } from '@nestjs/passport';\n"
    "@Injectable()\n"
    "export class JwtAuthGuard extends AuthGuard('jwt') {}\n"
)

_DOCS_GUARD = (
    "import { CanActivate, ExecutionContext, Injectable, UnauthorizedException }"
    " from '@nestjs/common';\n"
    "import { JwtService } from '@nestjs/jwt';\n"
    "@Injectable()\n"
    "export class AuthGuard implements CanActivate {\n"
    "  constructor(private jwtService: JwtService) {}\n"
    "  async canActivate(context: ExecutionContext): Promise<boolean> {\n"
    "    const request = context.switchToHttp().getRequest();\n"
    "    const token = this.extractTokenFromHeader(request);\n"
    "    if (!token) {\n"
    "      throw new UnauthorizedException();\n"
    "    }\n"
    "    try {\n"
    "      const payload = await this.jwtService.verifyAsync(token, { secret: 'secret' });\n"
    "      request['user'] = payload;\n"
    "    } catch {\n"
    "      throw new UnauthorizedException();\n"
    "    }\n"
    "    return true;\n"
    "  }\n"
    "  private extractTokenFromHeader(request: any): string | undefined {\n"
    "    const [type, token] = request.headers.authorization?.split(' ') ?? [];\n"
    "    return type === 'Bearer' ? token : undefined;\n"
    "  }\n"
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


def _ctrl_with_guard(guard_code: str) -> dict[str, str]:
    return {
        "src/auth.guard.ts": guard_code,
        "src/cats.controller.ts": (
            "import { Controller, Get, UseGuards } from '@nestjs/common';\n"
            "import { AuthGuard } from './auth.guard';\n"
            "@Controller('cats')\n"
            "@UseGuards(AuthGuard)\n"
            "export class CatsController {\n"
            "  @Get()\n"
            "  findAll() { return []; }\n"
            "}\n"
        ),
    }


def test_guard_with_private_helper_docs_example_is_protected(tmp_path: Path) -> None:
    eps = _index(tmp_path, _ctrl_with_guard(_DOCS_GUARD))
    assert len(eps) == 1
    assert eps[0]["auth_status"] == "protected"


def test_guard_helper_returning_fixed_text_is_not_protected(tmp_path: Path) -> None:
    guard = _DOCS_GUARD.replace(
        "    const [type, token] = request.headers.authorization?.split(' ') ?? [];\n"
        "    return type === 'Bearer' ? token : undefined;\n",
        "    return 'fixed-token';\n",
    )
    eps = _index(tmp_path, _ctrl_with_guard(guard))
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"


def test_guard_helper_result_ignored_is_not_protected(tmp_path: Path) -> None:
    guard = (
        "import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';\n"
        "@Injectable()\n"
        "export class AuthGuard implements CanActivate {\n"
        "  async canActivate(context: ExecutionContext): Promise<boolean> {\n"
        "    const request = context.switchToHttp().getRequest();\n"
        "    this.extractTokenFromHeader(request);\n"
        "    return true;\n"
        "  }\n"
        "  private extractTokenFromHeader(request: any): string | undefined {\n"
        "    const [type, token] = request.headers.authorization?.split(' ') ?? [];\n"
        "    return type === 'Bearer' ? token : undefined;\n"
        "  }\n"
        "}\n"
    )
    eps = _index(tmp_path, _ctrl_with_guard(guard))
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"


def test_guard_returning_true_in_catch_is_not_protected(tmp_path: Path) -> None:
    guard = (
        "import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';\n"
        "import { JwtService } from '@nestjs/jwt';\n"
        "@Injectable()\n"
        "export class AuthGuard implements CanActivate {\n"
        "  constructor(private jwtService: JwtService) {}\n"
        "  async canActivate(context: ExecutionContext): Promise<boolean> {\n"
        "    const request = context.switchToHttp().getRequest();\n"
        "    const token = this.extractTokenFromHeader(request);\n"
        "    try {\n"
        "      await this.jwtService.verifyAsync(token, { secret: 'secret' });\n"
        "    } catch {\n"
        "      return true;\n"
        "    }\n"
        "    return true;\n"
        "  }\n"
        "  private extractTokenFromHeader(request: any): string | undefined {\n"
        "    const [type, token] = request.headers.authorization?.split(' ') ?? [];\n"
        "    return type === 'Bearer' ? token : undefined;\n"
        "  }\n"
        "}\n"
    )
    eps = _index(tmp_path, _ctrl_with_guard(guard))
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"


def test_guard_disallowed_helper_shapes_are_not_determined(tmp_path: Path) -> None:
    # Getter helper
    getter_guard = _DOCS_GUARD.replace(
        "this.extractTokenFromHeader(request)", "this.extractTokenFromHeader"
    ).replace(
        "private extractTokenFromHeader(request: any): string | undefined {",
        "private get extractTokenFromHeader(): string | undefined {\n    const request: any = {};",
    )
    eps = _index(tmp_path / "getter", _ctrl_with_guard(getter_guard))
    assert eps[0]["auth_status"] == "not_determined"

    # Static helper
    static_guard = _DOCS_GUARD.replace(
        "private extractTokenFromHeader", "private static extractTokenFromHeader"
    )
    eps = _index(tmp_path / "static", _ctrl_with_guard(static_guard))
    assert eps[0]["auth_status"] == "not_determined"

    # Property holding a function
    prop_guard = (
        "import { CanActivate, ExecutionContext, Injectable, UnauthorizedException }"
        " from '@nestjs/common';\n"
        "import { JwtService } from '@nestjs/jwt';\n"
        "@Injectable()\n"
        "export class AuthGuard implements CanActivate {\n"
        "  constructor(private jwtService: JwtService) {}\n"
        "  private extractTokenFromHeader = (request: any) => {\n"
        "    const [type, token] = request.headers.authorization?.split(' ') ?? [];\n"
        "    return type === 'Bearer' ? token : undefined;\n"
        "  };\n"
        "  async canActivate(context: ExecutionContext): Promise<boolean> {\n"
        "    const request = context.switchToHttp().getRequest();\n"
        "    const token = this.extractTokenFromHeader(request);\n"
        "    if (!token) throw new UnauthorizedException();\n"
        "    try { await this.jwtService.verifyAsync(token); } catch {\n"
        "      throw new UnauthorizedException();\n"
        "    }\n"
        "    return true;\n"
        "  }\n"
        "}\n"
    )
    eps = _index(tmp_path / "prop", _ctrl_with_guard(prop_guard))
    assert eps[0]["auth_status"] == "not_determined"

    # Helper that changes the request
    mutating_guard = _DOCS_GUARD.replace(
        "    const [type, token] = request.headers.authorization?.split(' ') ?? [];\n",
        "    request.headers.authorization = 'Bearer forged';\n"
        "    const [type, token] = request.headers.authorization?.split(' ') ?? [];\n",
    )
    eps = _index(tmp_path / "mut", _ctrl_with_guard(mutating_guard))
    assert eps[0]["auth_status"] == "not_determined"

    # Overridden helper in another file
    files = _ctrl_with_guard(_DOCS_GUARD)
    files["src/patch.ts"] = (
        "import { AuthGuard } from './auth.guard';\n"
        "(AuthGuard.prototype as any).extractTokenFromHeader = () => 'x';\n"
    )
    eps = _index(tmp_path / "override", files)
    assert eps[0]["auth_status"] == "not_determined"


def test_project_decorator_on_class_and_method_is_protected(tmp_path: Path) -> None:
    files = {
        "src/jwt-auth.guard.ts": _JWT_GUARD,
        "src/auth.decorator.ts": (
            "import { applyDecorators, SetMetadata, UseGuards } from '@nestjs/common';\n"
            "import { JwtAuthGuard } from './jwt-auth.guard';\n"
            "export function Auth(...roles: string[]) {\n"
            "  return applyDecorators(SetMetadata('roles', roles), UseGuards(JwtAuthGuard));\n"
            "}\n"
        ),
        "src/cats.controller.ts": (
            "import { Controller, Get } from '@nestjs/common';\n"
            "import { Auth } from './auth.decorator';\n"
            "@Controller('cats')\n"
            "@Auth('admin')\n"
            "export class CatsController {\n"
            "  @Get()\n"
            "  findAll() { return []; }\n"
            "}\n"
        ),
        "src/dogs.controller.ts": (
            "import { Controller, Get } from '@nestjs/common';\n"
            "import { Auth } from './auth.decorator';\n"
            "@Controller('dogs')\n"
            "export class DogsController {\n"
            "  @Auth('user')\n"
            "  @Get()\n"
            "  findAll() { return []; }\n"
            "}\n"
        ),
    }
    eps = _index(tmp_path, files)
    assert len(eps) == 2
    assert all(ep["auth_status"] == "protected" for ep in eps)


def test_project_decorator_open_twins_are_not_protected(tmp_path: Path) -> None:
    # applyDecorators with only SetMetadata
    files_meta = {
        "src/auth.decorator.ts": (
            "import { applyDecorators, SetMetadata } from '@nestjs/common';\n"
            "export function Auth(...roles: string[]) {\n"
            "  return applyDecorators(SetMetadata('roles', roles));\n"
            "}\n"
        ),
        "src/cats.controller.ts": (
            "import { Controller, Get } from '@nestjs/common';\n"
            "import { Auth } from './auth.decorator';\n"
            "@Controller('cats')\n"
            "@Auth('admin')\n"
            "export class CatsController {\n"
            "  @Get()\n"
            "  findAll() { return []; }\n"
            "}\n"
        ),
    }
    eps = _index(tmp_path / "only_meta", files_meta)
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    # Project function called applyDecorators (not from @nestjs/common)
    files_fake_apply = {
        "src/jwt-auth.guard.ts": _JWT_GUARD,
        "src/auth.decorator.ts": (
            "import { UseGuards } from '@nestjs/common';\n"
            "import { JwtAuthGuard } from './jwt-auth.guard';\n"
            "function applyDecorators(..._decs: any[]) { return () => {}; }\n"
            "export function Auth() {\n"
            "  return applyDecorators(UseGuards(JwtAuthGuard));\n"
            "}\n"
        ),
        "src/cats.controller.ts": (
            "import { Controller, Get } from '@nestjs/common';\n"
            "import { Auth } from './auth.decorator';\n"
            "@Controller('cats')\n"
            "@Auth()\n"
            "export class CatsController {\n"
            "  @Get()\n"
            "  findAll() { return []; }\n"
            "}\n"
        ),
    }
    eps = _index(tmp_path / "fake_apply", files_fake_apply)
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"


def test_project_decorator_rejected_shapes_are_not_determined(tmp_path: Path) -> None:
    def run_dec(sub: str, dec_body: str) -> str:
        files = {
            "src/jwt-auth.guard.ts": _JWT_GUARD,
            "src/auth.decorator.ts": (
                "import { applyDecorators, SetMetadata, UseGuards } from '@nestjs/common';\n"
                "import { JwtAuthGuard } from './jwt-auth.guard';\n"
                f"{dec_body}\n"
            ),
            "src/cats.controller.ts": (
                "import { Controller, Get } from '@nestjs/common';\n"
                "import { Auth } from './auth.decorator';\n"
                "@Controller('cats')\n"
                "@Auth('admin')\n"
                "export class CatsController {\n"
                "  @Get()\n"
                "  findAll() { return []; }\n"
                "}\n"
            ),
        }
        eps = _index(tmp_path / sub, files)
        assert len(eps) == 1
        return eps[0]["auth_status"]

    # Condition
    assert (
        run_dec(
            "cond",
            "export function Auth(role: string) {\n"
            "  if (role === 'admin') return applyDecorators(UseGuards(JwtAuthGuard));\n"
            "  return applyDecorators();\n"
            "}",
        )
        == "not_determined"
    )
    # Spread
    assert (
        run_dec(
            "spread",
            "const extra: any[] = [];\n"
            "export function Auth() {\n"
            "  return applyDecorators(...extra, UseGuards(JwtAuthGuard));\n"
            "}",
        )
        == "not_determined"
    )
    # More than one statement / return
    assert (
        run_dec(
            "multi",
            "export function Auth() {\n"
            "  const x = SetMetadata('a', 1);\n"
            "  return applyDecorators(x, UseGuards(JwtAuthGuard));\n"
            "}",
        )
        == "not_determined"
    )
    # Argument choosing the guard
    assert (
        run_dec(
            "arg_guard",
            "export function Auth(guard: any) {\n  return applyDecorators(UseGuards(guard));\n}",
        )
        == "not_determined"
    )
    # Unknown inner decorator
    assert (
        run_dec(
            "unknown_inner",
            "const Custom = () => () => {};\n"
            "export function Auth() {\n"
            "  return applyDecorators(Custom(), UseGuards(JwtAuthGuard));\n"
            "}",
        )
        == "not_determined"
    )


def test_base_controller_guard_inheritance_and_open_twins(tmp_path: Path) -> None:
    # Protected: inherits @UseGuards(JwtAuthGuard) from base
    eps = _index(
        tmp_path / "inherited",
        {
            "src/jwt-auth.guard.ts": _JWT_GUARD,
            "src/base.ts": (
                "import { UseGuards } from '@nestjs/common';\n"
                "import { JwtAuthGuard } from './jwt-auth.guard';\n"
                "@UseGuards(JwtAuthGuard)\n"
                "export class Base {}\n"
            ),
            "src/cats.controller.ts": (
                "import { Controller, Get } from '@nestjs/common';\n"
                "import { Base } from './base';\n"
                "@Controller('cats')\n"
                "export class CatsController extends Base {\n"
                "  @Get()\n"
                "  findAll() { return []; }\n"
                "}\n"
            ),
        },
    )
    assert len(eps) == 1
    assert eps[0]["auth_status"] == "protected"

    # Open twin: base class without a guard
    eps = _index(
        tmp_path / "open_base",
        {
            "src/base.ts": "export class Base {}\n",
            "src/cats.controller.ts": (
                "import { Controller, Get } from '@nestjs/common';\n"
                "import { Base } from './base';\n"
                "@Controller('cats')\n"
                "export class CatsController extends Base {\n"
                "  @Get()\n"
                "  findAll() { return []; }\n"
                "}\n"
            ),
        },
    )
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    # Open twin: controller's own @UseGuards(ThrottlerGuard) replaces base's guard
    eps = _index(
        tmp_path / "replaced",
        {
            "src/jwt-auth.guard.ts": _JWT_GUARD,
            "src/base.ts": (
                "import { UseGuards } from '@nestjs/common';\n"
                "import { JwtAuthGuard } from './jwt-auth.guard';\n"
                "@UseGuards(JwtAuthGuard)\n"
                "export class Base {}\n"
            ),
            "src/cats.controller.ts": (
                "import { Controller, Get, UseGuards } from '@nestjs/common';\n"
                "import { ThrottlerGuard } from '@nestjs/throttler';\n"
                "import { Base } from './base';\n"
                "@Controller('cats')\n"
                "@UseGuards(ThrottlerGuard)\n"
                "export class CatsController extends Base {\n"
                "  @Get()\n"
                "  findAll() { return []; }\n"
                "}\n"
            ),
        },
    )
    assert len(eps) == 1
    assert eps[0]["auth_status"] != "protected"

    # Mixin base stays not_determined
    eps = _index(
        tmp_path / "mixin",
        {
            "src/cats.controller.ts": (
                "import { Controller, Get } from '@nestjs/common';\n"
                "function Mixin(b: any) { return b; }\n"
                "class Base {}\n"
                "@Controller('cats')\n"
                "export class CatsController extends Mixin(Base) {\n"
                "  @Get()\n"
                "  findAll() { return []; }\n"
                "}\n"
            ),
        },
    )
    assert len(eps) == 1
    assert eps[0]["auth_status"] == "not_determined"


def test_reflector_bypass_stays_not_determined(tmp_path: Path) -> None:
    files = {
        "src/jwt-auth.guard.ts": (
            "import { ExecutionContext, Injectable, SetMetadata } from '@nestjs/common';\n"
            "import { Reflector } from '@nestjs/core';\n"
            "import { AuthGuard } from '@nestjs/passport';\n"
            "export const Public = () => SetMetadata('isPublic', true);\n"
            "@Injectable()\n"
            "export class JwtAuthGuard extends AuthGuard('jwt') {\n"
            "  constructor(private reflector: Reflector) { super(); }\n"
            "  canActivate(context: ExecutionContext) {\n"
            "    const isPublic = this.reflector.getAllAndOverride<boolean>('isPublic', [\n"
            "      context.getHandler(), context.getClass(),\n"
            "    ]);\n"
            "    if (isPublic) return true;\n"
            "    return super.canActivate(context);\n"
            "  }\n"
            "}\n"
        ),
        "src/cats.controller.ts": (
            "import { Controller, Get, UseGuards } from '@nestjs/common';\n"
            "import { JwtAuthGuard, Public } from './jwt-auth.guard';\n"
            "@Controller('cats')\n"
            "@UseGuards(JwtAuthGuard)\n"
            "export class CatsController {\n"
            "  @Public()\n"
            "  @Get('open')\n"
            "  open() { return []; }\n"
            "}\n"
        ),
    }
    eps = _index(tmp_path, files)
    assert len(eps) == 1
    assert eps[0]["auth_status"] == "not_determined"
