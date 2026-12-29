"""Tests for PR-5b: Next.js middleware.ts login (verified auth + literal matcher only)."""
# ruff: noqa: E501

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import AUTH_STATUS_PROTECTED, resolve_route_auth_status
from arch_indexer.indexer import run_index

NEXT_PKG = '{"name":"app","type":"module","dependencies":{"next":"15.0.0","@clerk/nextjs":"6.0.0","next-auth":"5.0.0","@supabase/ssr":"0.5.0","jose":"5.0.0"}}'
TSCONFIG = '{"compilerOptions":{"baseUrl":".","paths":{"@/*":["./*"]}}}'
OPEN_API_ROUTE = (
    "import { NextResponse } from 'next/server'\n"
    "export async function GET() {\n"
    "  return NextResponse.json([])\n"
    "}\n"
)


def _status(
    tmp_path: Path,
    files: dict[str, str],
    route_file: str = "app/api/items/route.ts",
) -> str:
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    cache = tmp_path.parent / f"{tmp_path.name}.cache"
    run_index(tmp_path, offline=True, tier2_only=True, cache_dir=cache)
    con = sqlite3.connect(RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute(
            "SELECT * FROM entrypoints WHERE kind = 'http' AND file_path = ?", (route_file,)
        ).fetchall()
        assert len(rows) == 1
        return resolve_route_auth_status(dict(rows[0]))
    finally:
        con.close()


TRAP_CASES: dict[str, dict[str, str]] = {
    "trap1_clerk_bare": {
        "package.json": NEXT_PKG,
        "middleware.ts": (
            "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
            "export default clerkMiddleware()\n"
            "export const config = { matcher: ['/api/:path*'] }\n"
        ),
        "app/api/items/route.ts": OPEN_API_ROUTE,
    },
    "trap1_clerk_callback_without_protect": {
        "package.json": NEXT_PKG,
        "middleware.ts": (
            "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
            "export default clerkMiddleware(async (auth, req) => {\n"
            "  await auth()\n"
            "})\n"
            "export const config = { matcher: ['/api/:path*'] }\n"
        ),
        "app/api/items/route.ts": OPEN_API_ROUTE,
    },
    "trap2_unverified_cookie_redirect": {
        "package.json": NEXT_PKG,
        "middleware.ts": (
            "import { NextResponse } from 'next/server'\n"
            "import type { NextRequest } from 'next/server'\n"
            "export function middleware(req: NextRequest) {\n"
            "  if (!req.cookies.get('session')) {\n"
            "    return NextResponse.redirect(new URL('/login', req.url))\n"
            "  }\n"
            "  return NextResponse.next()\n"
            "}\n"
            "export const config = { matcher: ['/api/:path*'] }\n"
        ),
        "app/api/items/route.ts": OPEN_API_ROUTE,
    },
    "trap2_unverified_header_401": {
        "package.json": NEXT_PKG,
        "middleware.ts": (
            "import { NextResponse } from 'next/server'\n"
            "import type { NextRequest } from 'next/server'\n"
            "export function middleware(req: NextRequest) {\n"
            "  if (!req.headers.get('authorization')) {\n"
            "    return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  }\n"
            "  return NextResponse.next()\n"
            "}\n"
            "export const config = { matcher: ['/api/:path*'] }\n"
        ),
        "app/api/items/route.ts": OPEN_API_ROUTE,
    },
    "trap3_negative_lookahead_matcher": {
        "package.json": NEXT_PKG,
        "middleware.ts": (
            "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
            "export default clerkMiddleware(async (auth) => {\n"
            "  await auth.protect()\n"
            "})\n"
            "export const config = { matcher: ['/((?!api|_next).*)'] }\n"
        ),
        "app/api/items/route.ts": OPEN_API_ROUTE,
    },
    "trap3_computed_matcher": {
        "package.json": NEXT_PKG,
        "middleware.ts": (
            "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
            "const routes = ['/api/:path*']\n"
            "export default clerkMiddleware(async (auth) => {\n"
            "  await auth.protect()\n"
            "})\n"
            "export const config = { matcher: routes }\n"
        ),
        "app/api/items/route.ts": OPEN_API_ROUTE,
    },
    "trap3_missing_matcher": {
        "package.json": NEXT_PKG,
        "middleware.ts": (
            "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
            "export default clerkMiddleware(async (auth) => {\n"
            "  await auth.protect()\n"
            "})\n"
        ),
        "app/api/items/route.ts": OPEN_API_ROUTE,
    },
    "trap_non_matching_literal_matcher": {
        "package.json": NEXT_PKG,
        "middleware.ts": (
            "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
            "export default clerkMiddleware(async (auth) => {\n"
            "  await auth.protect()\n"
            "})\n"
            "export const config = { matcher: ['/dashboard/:path*'] }\n"
        ),
        "app/api/items/route.ts": OPEN_API_ROUTE,
    },
    "trap_clerk_unenforced_with_header_check": {
        "package.json": NEXT_PKG,
        "middleware.ts": (
            "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
            "import { NextResponse } from 'next/server'\n"
            "export default clerkMiddleware(async (auth, req) => {\n"
            "  await auth()\n"
            "  if (!req.headers.get('authorization')) {\n"
            "    return NextResponse.json({}, { status: 401 })\n"
            "  }\n"
            "})\n"
            "export const config = { matcher: ['/api/:path*'] }\n"
        ),
        "app/api/items/route.ts": OPEN_API_ROUTE,
    },
    "trap_unexported_config_and_middleware": {
        "package.json": NEXT_PKG,
        "middleware.ts": (
            "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
            "const config = { matcher: ['/api/:path*'] }\n"
            "export function helper() { return config }\n"
            "const middleware = clerkMiddleware(async (auth) => {\n"
            "  await auth.protect()\n"
            "})\n"
        ),
        "app/api/items/route.ts": OPEN_API_ROUTE,
    },
    "trap_custom_param_group_matcher": {
        "package.json": NEXT_PKG,
        "middleware.ts": (
            "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
            "export default clerkMiddleware(async (auth) => {\n"
            "  await auth.protect()\n"
            "})\n"
            "export const config = { matcher: ['/api/:version(items|other)'] }\n"
        ),
        "app/api/items/route.ts": OPEN_API_ROUTE,
    },
    "trap_root_without_matcher_shadows_src_middleware": {
        "package.json": NEXT_PKG,
        "middleware.ts": (
            "import { NextResponse } from 'next/server'\n"
            "export function middleware() { return NextResponse.next() }\n"
        ),
        "src/middleware.ts": (
            "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
            "export default clerkMiddleware(async (auth) => {\n"
            "  await auth.protect()\n"
            "})\n"
            "export const config = { matcher: ['/api/:path*'] }\n"
        ),
        "app/api/items/route.ts": OPEN_API_ROUTE,
    },
}


POSITIVE_CASES: dict[str, tuple[dict[str, str], str]] = {
    "next_10_clerk_middleware": (
        {
            "package.json": NEXT_PKG,
            "middleware.ts": (
                "import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server'\n"
                "const isProtected = createRouteMatcher(['/api/(.*)'])\n"
                "export default clerkMiddleware(async (auth, req) => {\n"
                "  if (isProtected(req)) await auth.protect()\n"
                "})\n"
                "export const config = { matcher: ['/(api|trpc)(.*)'] }\n"
            ),
            "app/api/items/route.ts": OPEN_API_ROUTE,
        },
        "app/api/items/route.ts",
    ),
    "clerk_middleware_unconditional_protect": (
        {
            "package.json": NEXT_PKG,
            "middleware.ts": (
                "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
                "export default clerkMiddleware(async (auth) => {\n"
                "  await auth.protect()\n"
                "})\n"
                "export const config = { matcher: '/api/:path*' }\n"
            ),
            "app/api/items/route.ts": OPEN_API_ROUTE,
        },
        "app/api/items/route.ts",
    ),
    "m_chain_map_next_auth_wrapper": (
        {
            "package.json": NEXT_PKG,
            "tsconfig.json": TSCONFIG,
            "auth.ts": (
                "import NextAuth from 'next-auth'\n"
                "export const { auth } = NextAuth({ providers: [] })\n"
            ),
            "middleware.ts": (
                "import { auth } from '@/auth'\n"
                "export default auth((req) => {\n"
                "  if (!req.auth) {\n"
                "    return Response.redirect(new URL('/login', req.nextUrl.origin))\n"
                "  }\n"
                "})\n"
                "export const config = { matcher: ['/api/:path*'] }\n"
            ),
            "app/api/items/route.ts": OPEN_API_ROUTE,
        },
        "app/api/items/route.ts",
    ),
    "supabase_get_user_middleware": (
        {
            "package.json": NEXT_PKG,
            "middleware.ts": (
                "import { createServerClient } from '@supabase/ssr'\n"
                "import { NextResponse } from 'next/server'\n"
                "import type { NextRequest } from 'next/server'\n"
                "export async function middleware(req: NextRequest) {\n"
                "  const supabase = createServerClient(\n"
                "    process.env.NEXT_PUBLIC_SUPABASE_URL!,\n"
                "    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,\n"
                "    { cookies: { getAll() { return req.cookies.getAll() } } }\n"
                "  )\n"
                "  const { data: { user } } = await supabase.auth.getUser()\n"
                "  if (!user) return NextResponse.redirect(new URL('/login', req.url))\n"
                "  return NextResponse.next()\n"
                "}\n"
                "export const config = { matcher: ['/api/:path*'] }\n"
            ),
            "app/api/items/route.ts": OPEN_API_ROUTE,
        },
        "app/api/items/route.ts",
    ),
    "jose_jwt_verify_middleware": (
        {
            "package.json": NEXT_PKG,
            "middleware.ts": (
                "import { jwtVerify } from 'jose'\n"
                "import { NextResponse } from 'next/server'\n"
                "import type { NextRequest } from 'next/server'\n"
                "export async function middleware(req: NextRequest) {\n"
                "  const token = req.cookies.get('session')?.value\n"
                "  if (!token) return NextResponse.redirect(new URL('/login', req.url))\n"
                "  try {\n"
                "    await jwtVerify(token, new TextEncoder().encode(process.env.JWT_SECRET))\n"
                "    return NextResponse.next()\n"
                "  } catch {\n"
                "    return NextResponse.redirect(new URL('/login', req.url))\n"
                "  }\n"
                "}\n"
                "export const config = { matcher: ['/api/:path*'] }\n"
            ),
            "app/api/items/route.ts": OPEN_API_ROUTE,
        },
        "app/api/items/route.ts",
    ),
    "src_middleware_ts": (
        {
            "package.json": NEXT_PKG,
            "src/middleware.ts": (
                "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
                "export default clerkMiddleware(async (auth) => {\n"
                "  await auth.protect()\n"
                "})\n"
                "export const config = { matcher: ['/api/:path*'] }\n"
            ),
            "src/app/api/items/route.ts": OPEN_API_ROUTE,
        },
        "src/app/api/items/route.ts",
    ),
    "jose_jwt_verify_bearer_header_middleware": (
        {
            "package.json": NEXT_PKG,
            "middleware.ts": (
                "import { jwtVerify } from 'jose'\n"
                "import { NextResponse } from 'next/server'\n"
                "import type { NextRequest } from 'next/server'\n"
                "export async function middleware(req: NextRequest) {\n"
                "  const authHeader = req.headers.get('authorization')\n"
                "  if (!authHeader) return NextResponse.json({}, { status: 401 })\n"
                "  try {\n"
                "    await jwtVerify(authHeader, new TextEncoder().encode(process.env.JWT_SECRET))\n"
                "    return NextResponse.next()\n"
                "  } catch {\n"
                "    return NextResponse.json({}, { status: 401 })\n"
                "  }\n"
                "}\n"
                "export const config = { matcher: ['/api/:path*'] }\n"
            ),
            "app/api/items/route.ts": OPEN_API_ROUTE,
        },
        "app/api/items/route.ts",
    ),
}


@pytest.mark.parametrize("name", sorted(TRAP_CASES))
def test_nextjs_middleware_traps_not_protected(tmp_path: Path, name: str) -> None:
    assert _status(tmp_path, TRAP_CASES[name]) != AUTH_STATUS_PROTECTED


@pytest.mark.parametrize("name", sorted(POSITIVE_CASES))
def test_nextjs_middleware_positive_protected(tmp_path: Path, name: str) -> None:
    files, route_file = POSITIVE_CASES[name]
    assert _status(tmp_path, files, route_file=route_file) == AUTH_STATUS_PROTECTED


def test_nextjs_middleware_monorepo_isolation(tmp_path: Path) -> None:
    files = {
        "apps/web/package.json": NEXT_PKG,
        "apps/web/middleware.ts": (
            "import { clerkMiddleware } from '@clerk/nextjs/server'\n"
            "export default clerkMiddleware(async (auth) => {\n"
            "  await auth.protect()\n"
            "})\n"
            "export const config = { matcher: ['/api/:path*'] }\n"
        ),
        "apps/web/app/api/items/route.ts": OPEN_API_ROUTE,
        "apps/other/package.json": NEXT_PKG,
        "apps/other/app/api/items/route.ts": OPEN_API_ROUTE,
    }
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    cache = tmp_path.parent / f"{tmp_path.name}.cache"
    run_index(tmp_path, offline=True, tier2_only=True, cache_dir=cache)
    con = sqlite3.connect(RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    try:
        rows = {
            r["file_path"]: resolve_route_auth_status(dict(r))
            for r in con.execute("SELECT * FROM entrypoints WHERE kind = 'http'").fetchall()
        }
        assert rows["apps/web/app/api/items/route.ts"] == AUTH_STATUS_PROTECTED
        assert rows["apps/other/app/api/items/route.ts"] != AUTH_STATUS_PROTECTED
    finally:
        con.close()
