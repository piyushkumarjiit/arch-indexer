"""Login status tests for Supabase (@supabase/ssr), iron-session, and @hono/clerk-auth."""
# ruff: noqa: E501

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index

NEXT_PKG = '{"dependencies": {"next": "15.0.0", "@supabase/ssr": "0.5.0", "iron-session": "8.0.0"}}'
HONO_PKG = '{"dependencies": {"hono": "4.0.0", "@hono/clerk-auth": "2.0.0"}}'

SUPABASE_FACTORY = """import { createServerClient } from '@supabase/ssr'
import { cookies } from 'next/headers'
export async function createClient() {
  const cookieStore = await cookies()
  return createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
    { cookies: { getAll() { return cookieStore.getAll() } } }
  )
}
"""

SUPABASE_BROWSER_FACTORY = """import { createBrowserClient } from '@supabase/ssr'
export function createClient() {
  return createBrowserClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!
  )
}
"""

SUPABASE_SERVICE_ROLE_FACTORY = """import { createServerClient } from '@supabase/ssr'
import { cookies } from 'next/headers'
export async function createClient() {
  const cookieStore = await cookies()
  return createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.SUPABASE_SERVICE_ROLE_KEY!,
    { cookies: { getAll() { return cookieStore.getAll() } } }
  )
}
"""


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


def _next_supabase(body: str, factory: str = SUPABASE_FACTORY) -> dict[str, str]:
    return {
        "package.json": NEXT_PKG,
        "utils/supabase/server.ts": factory,
        "app/api/items/route.ts": (
            "import { createClient } from '../../../utils/supabase/server'\n"
            "import { NextResponse } from 'next/server'\n"
            f"{body}"
        ),
    }


def _next_iron(body: str) -> dict[str, str]:
    return {
        "package.json": NEXT_PKG,
        "app/api/items/route.ts": (
            "import { getIronSession } from 'iron-session'\n"
            "import { cookies } from 'next/headers'\n"
            "import { NextResponse } from 'next/server'\n"
            f"{body}"
        ),
    }


def _hono_clerk(body: str) -> dict[str, str]:
    return {
        "package.json": HONO_PKG,
        "index.ts": (
            "import { Hono } from 'hono'\n"
            "import { clerkMiddleware, getAuth } from '@hono/clerk-auth'\n"
            "const app = new Hono()\n"
            "app.use('*', clerkMiddleware())\n"
            f"{body}\n"
            "export default app\n"
        ),
    }


PROTECTED_CASES: dict[str, tuple[dict[str, str], str]] = {
    "supabase_if_not_user": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const { data: { user } } = await supabase.auth.getUser()\n"
            "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
    ),
    "supabase_error_or_not_user": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const { data: { user }, error } = await supabase.auth.getUser()\n"
            "  if (error || !user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
    ),
    "supabase_error_or_opt_data_user": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const { data, error } = await supabase.auth.getUser()\n"
            "  if (error || !data?.user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
    ),
    "supabase_not_data_user": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const { data } = await supabase.auth.getUser()\n"
            "  if (!data.user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
    ),
    "supabase_direct_createServerClient": (
        {
            "package.json": NEXT_PKG,
            "app/api/items/route.ts": (
                "import { createServerClient } from '@supabase/ssr'\n"
                "import { cookies } from 'next/headers'\n"
                "import { NextResponse } from 'next/server'\n"
                "export async function GET() {\n"
                "  const cookieStore = await cookies()\n"
                "  const supabase = createServerClient(\n"
                "    process.env.NEXT_PUBLIC_SUPABASE_URL!,\n"
                "    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,\n"
                "    { cookies: { getAll() { return cookieStore.getAll() } } }\n"
                "  )\n"
                "  const { data: { user } } = await supabase.auth.getUser()\n"
                "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
                "  return NextResponse.json([])\n"
                "}\n"
            ),
        },
        "app/api/items/route.ts",
    ),
    "iron_userId": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!session.userId) return new Response('no', { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
    ),
    "iron_user": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!session.user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
    ),
    "iron_user_generic": (
        _next_iron(
            "interface SessionData { user?: { id: string } }\n"
            "export async function GET() {\n"
            "  const session = await getIronSession<SessionData>(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!session.user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
    ),
    "iron_isLoggedIn": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!session.isLoggedIn) return new Response('no', { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
    ),
    "hono_clerk_getAuth": (
        _hono_clerk(
            "app.use('/items', async (c, next) => {\n"
            "  const auth = getAuth(c)\n"
            "  if (!auth?.userId) return c.json({ message: 'no' }, 401)\n"
            "  await next()\n"
            "})\n"
            "app.get('/items', (c) => c.json([]))"
        ),
        "index.ts",
    ),
}


OPEN_TWINS: dict[str, tuple[dict[str, str], str, str | None]] = {
    # 1. Read only for display
    "supabase_display_only": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const { data: { user } } = await supabase.auth.getUser()\n"
            "  return NextResponse.json({ name: user?.email ?? null })\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        None,
    ),
    "iron_display_only": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  return NextResponse.json({ userId: session.userId ?? null })\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        None,
    ),
    "hono_clerk_display_only": (
        _hono_clerk(
            "app.use('/items', async (c, next) => {\n"
            "  const auth = getAuth(c)\n"
            "  c.set('userId', auth?.userId ?? null)\n"
            "  await next()\n"
            "})\n"
            "app.get('/items', (c) => c.json([]))"
        ),
        "index.ts",
        None,
    ),
    # 2. Check runs after data was returned
    "supabase_check_after_return": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const { data: { user } } = await supabase.auth.getUser()\n"
            "  return NextResponse.json([])\n"
            "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        None,
    ),
    "iron_check_after_return": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  return NextResponse.json([])\n"
            "  if (!session.userId) return new Response('no', { status: 401 })\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        None,
    ),
    "hono_clerk_check_after_return": (
        _hono_clerk(
            "app.use('/items', async (c, next) => {\n"
            "  const auth = getAuth(c)\n"
            "  await next()\n"
            "  if (!auth?.userId) return c.json({ message: 'no' }, 401)\n"
            "})\n"
            "app.get('/items', (c) => c.json([]))"
        ),
        "index.ts",
        None,
    ),
    # 3. Check inside if (process.env.X)
    "supabase_inside_env": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const { data: { user } } = await supabase.auth.getUser()\n"
            "  if (process.env.ENFORCE_AUTH) {\n"
            "    if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  }\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_inside_env": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (process.env.ENFORCE_AUTH) {\n"
            "    if (!session.userId) return new Response('no', { status: 401 })\n"
            "  }\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "hono_clerk_inside_env": (
        _hono_clerk(
            "app.use('/items', async (c, next) => {\n"
            "  const auth = getAuth(c)\n"
            "  if (process.env.ENFORCE_AUTH) {\n"
            "    if (!auth?.userId) return c.json({ message: 'no' }, 401)\n"
            "  }\n"
            "  await next()\n"
            "})\n"
            "app.get('/items', (c) => c.json([]))"
        ),
        "index.ts",
        "not_determined",
    ),
    # 4. Check behind stranger-controlled condition
    "supabase_behind_stranger": (
        _next_supabase(
            "export async function GET(req: Request) {\n"
            "  const supabase = await createClient()\n"
            "  const { data: { user } } = await supabase.auth.getUser()\n"
            "  if (req.headers.get('x-strict')) {\n"
            "    if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  }\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    # 5. Local function not from package
    "local_getUser": (
        {
            "package.json": NEXT_PKG,
            "app/api/items/route.ts": (
                "import { NextResponse } from 'next/server'\n"
                "async function getUser() { return { id: '1' } }\n"
                "export async function GET() {\n"
                "  const user = await getUser()\n"
                "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
                "  return NextResponse.json([])\n"
                "}\n"
            ),
        },
        "app/api/items/route.ts",
        None,
    ),
    "local_getIronSession": (
        {
            "package.json": NEXT_PKG,
            "app/api/items/route.ts": (
                "import { NextResponse } from 'next/server'\n"
                "async function getIronSession() { return { userId: '1' } }\n"
                "export async function GET() {\n"
                "  const session = await getIronSession()\n"
                "  if (!session.userId) return new Response('no', { status: 401 })\n"
                "  return NextResponse.json([])\n"
                "}\n"
            ),
        },
        "app/api/items/route.ts",
        None,
    ),
    "local_getAuth": (
        {
            "package.json": HONO_PKG,
            "index.ts": (
                "import { Hono } from 'hono'\n"
                "function getAuth(_c: unknown) { return { userId: '1' } }\n"
                "const app = new Hono()\n"
                "app.use('/items', async (c, next) => {\n"
                "  const auth = getAuth(c)\n"
                "  if (!auth?.userId) return c.json({ message: 'no' }, 401)\n"
                "  await next()\n"
                "})\n"
                "app.get('/items', (c) => c.json([]))\n"
                "export default app\n"
            ),
        },
        "index.ts",
        None,
    ),
    # 6. getSession in place of getUser
    "supabase_getSession": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const { data: { session } } = await supabase.auth.getSession()\n"
            "  if (!session) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    # 7. Result of check is ignored
    "supabase_result_ignored": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const { data: { user } } = await supabase.auth.getUser()\n"
            "  if (!user) { console.log('anon') }\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        None,
    ),
    "iron_result_ignored": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!session.userId) { console.log('anon') }\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        None,
    ),
    "hono_clerk_result_ignored": (
        _hono_clerk(
            "app.use('/items', async (c, next) => {\n"
            "  const auth = getAuth(c)\n"
            "  if (!auth?.userId) { console.log('anon') }\n"
            "  await next()\n"
            "})\n"
            "app.get('/items', (c) => c.json([]))"
        ),
        "index.ts",
        None,
    ),
    # 8. Other spec constraints
    "supabase_createBrowserClient": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = createClient()\n"
            "  const { data: { user } } = await supabase.auth.getUser()\n"
            "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n",
            factory=SUPABASE_BROWSER_FACTORY,
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "supabase_service_role": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const { data: { user } } = await supabase.auth.getUser()\n"
            "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n",
            factory=SUPABASE_SERVICE_ROLE_FACTORY,
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "supabase_unreadable_maker": (
        {
            "package.json": NEXT_PKG,
            "app/api/items/route.ts": (
                "import { createClient } from '../../../utils/supabase/missing'\n"
                "import { NextResponse } from 'next/server'\n"
                "export async function GET() {\n"
                "  const supabase = await createClient()\n"
                "  const { data: { user } } = await supabase.auth.getUser()\n"
                "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
                "  return NextResponse.json([])\n"
                "}\n"
            ),
        },
        "app/api/items/route.ts",
        "not_determined",
    ),
    "supabase_other_member": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const res = await supabase.from('users').select('*')\n"
            "  if (!res) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "supabase_error_alone": (
        _next_supabase(
            "export async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const { error } = await supabase.auth.getUser()\n"
            "  if (error) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_if_not_session": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!session) return new Response('no', { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        None,
    ),
    "iron_written_field_before_check": (
        _next_iron(
            "export async function GET(req: Request) {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  session.userId = req.headers.get('x-user')\n"
            "  if (!session.userId) return new Response('no', { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_not_awaited": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!session.userId) return new Response('no', { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        None,
    ),
    "iron_captcha_passed": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!session.captchaPassed) return new Response('no', { status: 403 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_cart_id": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!session.cartId) return new Response('no', { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_views": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!session.views) return new Response('no', { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_onboarded": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!session.onboarded) return new Response('no', { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_spread_cart_id": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = { ...(await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })) }\n"
            "  if (!session.cartId) return new Response('no', { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_destructured_cart_id": (
        _next_iron(
            "export async function GET() {\n"
            "  const { cartId } = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!cartId) return new Response('no', { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_spread_prior_prop": (
        _next_iron(
            "export async function GET() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  const s = { user: { name: 'guest' }, ...session }\n"
            "  if (!s.user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json([])\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        None,
    ),
    "iron_local_helper_login": (
        _next_iron(
            "async function signIn(s: any, body: any) {\n"
            "  s.user = { email: body.email }\n"
            "  await s.save()\n"
            "}\n"
            "export async function POST(req: Request) {\n"
            "  const body = await req.json()\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  await signIn(session, body)\n"
            "  if (!session.user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json(session.user)\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_imported_helper_login": (
        {
            **_next_iron(
                "import { signIn } from '../../../lib/auth'\n"
                "export async function POST(req: Request) {\n"
                "  const body = await req.json()\n"
                "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
                "  await signIn(session, body)\n"
                "  if (!session.user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
                "  return NextResponse.json(session.user)\n"
                "}\n"
            ),
            "lib/auth.ts": (
                "export async function signIn(s: any, body: any) {\n"
                "  s.user = { email: body.email }\n"
                "  await s.save()\n"
                "}\n"
            ),
        },
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_object_assign": (
        _next_iron(
            "export async function POST() {\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  Object.assign(session, { user: { id: 1 } })\n"
            "  if (!session.user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json(session.user)\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "supabase_signin_then_getuser": (
        _next_supabase(
            "export async function POST() {\n"
            "  const supabase = await createClient()\n"
            "  await supabase.auth.signInAnonymously()\n"
            "  const { data: { user } } = await supabase.auth.getUser()\n"
            "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json(user)\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "supabase_two_clients": (
        _next_supabase(
            "export async function POST() {\n"
            "  const a = await createClient()\n"
            "  await a.auth.signInAnonymously()\n"
            "  const b = await createClient()\n"
            "  const { data: { user } } = await b.auth.getUser()\n"
            "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json(user)\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
    "supabase_no_arg_helper": (
        {
            **_next_supabase(
                "import { ensureGuest } from '../../../lib/guest'\n"
                "export async function POST() {\n"
                "  await ensureGuest()\n"
                "  const supabase = await createClient()\n"
                "  const { data: { user } } = await supabase.auth.getUser()\n"
                "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
                "  return NextResponse.json(user)\n"
                "}\n"
            ),
            "lib/guest.ts": (
                "import { createClient } from '../utils/supabase/server'\n"
                "export async function ensureGuest() {\n"
                "  const supabase = await createClient()\n"
                "  await supabase.auth.signInAnonymously()\n"
                "}\n"
            ),
        },
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_helper_opens_session": (
        {
            **_next_iron(
                "import { login } from '../../../lib/auth'\n"
                "export async function POST(req: Request) {\n"
                "  const body = await req.json()\n"
                "  await login(body)\n"
                "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
                "  if (!session.user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
                "  return NextResponse.json(session.user)\n"
                "}\n"
            ),
            "lib/auth.ts": (
                "import { getIronSession } from 'iron-session'\n"
                "import { cookies } from 'next/headers'\n"
                "export async function login(body: any) {\n"
                "  const s = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
                "  s.user = { email: body.email }\n"
                "  await s.save()\n"
                "}\n"
            ),
        },
        "app/api/items/route.ts",
        "not_determined",
    ),
    "supabase_guest_unresolved_redirect": (
        {
            **_next_supabase(
                "import { ensureGuest } from '../../../lib/guest'\n"
                "export async function POST() {\n"
                "  await ensureGuest()\n"
                "  const { data: { user } } = await (await createClient()).auth.getUser()\n"
                "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
                "  return NextResponse.json(user)\n"
                "}\n"
            ),
            "lib/guest.ts": (
                "import { redirect } from 'next/navigation'\n"
                "import { createClient } from '../utils/supabase/server'\n"
                "export async function ensureGuest() {\n"
                "  const supabase = await createClient()\n"
                "  const { error } = await supabase.auth.signInAnonymously()\n"
                "  if (error) redirect('/error')\n"
                "}\n"
            ),
        },
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_login_unresolved_redirect": (
        {
            **_next_iron(
                "import { login } from '../../../lib/auth'\n"
                "export async function POST() {\n"
                "  await login()\n"
                "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
                "  if (!session.user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
                "  return NextResponse.json(session.user)\n"
                "}\n"
            ),
            "lib/auth.ts": (
                "import { getIronSession } from 'iron-session'\n"
                "import { cookies } from 'next/headers'\n"
                "import { redirect } from 'next/navigation'\n"
                "export async function login() {\n"
                "  const s = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
                "  s.user = { guest: true }\n"
                "  await s.save()\n"
                "  if (process.env.ONBOARD) redirect('/onboarding')\n"
                "}\n"
            ),
        },
        "app/api/items/route.ts",
        "not_determined",
    ),
    "iron_alias_write": (
        _next_iron(
            "export async function POST(req: Request) {\n"
            "  const body = await req.json()\n"
            "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  const s = session\n"
            "  s.user = body.user\n"
            "  await s.save()\n"
            "  if (!session.user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json(session.user)\n"
            "}\n"
        ),
        "app/api/items/route.ts",
        "not_determined",
    ),
}


@pytest.mark.parametrize("case", PROTECTED_CASES)
def test_protected_cases(tmp_path: Path, case: str) -> None:
    files, route_file = PROTECTED_CASES[case]
    assert _status(tmp_path, files, route_file) == "protected"


@pytest.mark.parametrize("case", OPEN_TWINS)
def test_open_twins_never_protected(tmp_path: Path, case: str) -> None:
    files, route_file, want = OPEN_TWINS[case]
    got = _status(tmp_path, files, route_file)
    assert got != "protected"
    if want is not None:
        assert got == want


@pytest.mark.parametrize("earlier", ["...guest()", "...globalThis.defaults"])
def test_unread_value_spread_before_session_is_not_protected(tmp_path: Path, earlier: str) -> None:
    files = _next_iron(
        "import { guest } from 'some-lib'\n"
        "export async function GET() {\n"
        "  const session = await getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
        f"  const s = {{ {earlier}, ...session }}\n"
        "  if (!s.user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
        "  return NextResponse.json([])\n"
        "}\n"
    )
    assert _status(tmp_path, files) != "protected"


def _guest(body: str) -> str:
    return (
        "import { redirect } from 'next/navigation'\n"
        "import { createClient } from '../utils/supabase/server'\n"
        "export async function ensureGuest() {\n"
        "  const supabase = await createClient()\n"
        f"{body}"
        "}\n"
    )


@pytest.mark.parametrize(
    "helper",
    [
        "  const { error } = await supabase.auth.signInAnonymously()\n"
        "  if (error) redirect('/error')\n",
        "  if (process.env.CLOSED) redirect('/closed')\n"
        "  await supabase.auth.signInAnonymously()\n",
    ],
    ids=["writes_before_exit", "writes_after_exit"],
)
@pytest.mark.parametrize(
    "early",
    [
        "",
        "  if (req.headers.get('x-test')) {\n"
        "    return NextResponse.json({ error: 'no' }, { status: 401 })\n"
        "  }\n",
    ],
    ids=["plain", "early_refusal"],
)
def test_helper_that_may_sign_in_leaves_supabase_route_open(
    tmp_path: Path, helper: str, early: str
) -> None:
    """The helper signs every stranger in, on each path through the route."""
    files = {
        **_next_supabase(
            "import { ensureGuest } from '../../../lib/guest'\n"
            "export async function POST(req: Request) {\n"
            "  await ensureGuest()\n"
            f"{early}"
            "  const { data: { user } } = await (await createClient()).auth.getUser()\n"
            "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json(user)\n"
            "}\n"
        ),
        "lib/guest.ts": _guest(helper),
    }
    assert _status(tmp_path, files, "app/api/items/route.ts") == "not_determined"


def test_iron_login_helper_then_early_refusal_is_open(tmp_path: Path) -> None:
    """The write made by the helper still counts after the first path is done."""
    files, route_file, _ = OPEN_TWINS["iron_login_unresolved_redirect"]
    key = next(k for k in files if k.endswith("route.ts"))
    body = files[key].replace("POST()", "POST(req: Request)")
    early = "  if (req.headers.get('x-test')) return new Response('no', { status: 401 })\n"
    changed = body.replace("  await login()\n", "  await login()\n" + early)
    assert early in changed
    got = _status(tmp_path, {**files, key: changed}, route_file)
    assert got == "not_determined"


@pytest.mark.parametrize("exits_first", [False, True])
def test_helper_that_may_sign_in_inside_a_wrapper_leaves_route_open(
    tmp_path: Path, exits_first: bool
) -> None:
    """The wrapper is tried first and then run again: the sign-in counts both times."""
    leave = "  if (process.env.CLOSED) redirect('/closed')\n"
    sign_in = "  await supabase.auth.signInAnonymously()\n"
    files = {
        **_next_supabase(
            "import { prepare } from '../../../lib/prepare'\n"
            "export async function POST(req: Request) {\n"
            "  await prepare(req)\n"
            "  const { data: { user } } = await (await createClient()).auth.getUser()\n"
            "  if (!user) return NextResponse.json({ error: 'no' }, { status: 401 })\n"
            "  return NextResponse.json(user)\n"
            "}\n"
        ),
        "lib/prepare.ts": (
            "import { ensureGuest } from './guest'\n"
            "export async function prepare(req: Request) {\n"
            "  await ensureGuest()\n"
            "  return 1\n"
            "}\n"
        ),
        "lib/guest.ts": _guest(leave + sign_in if exits_first else sign_in + leave),
    }
    assert _status(tmp_path, files, "app/api/items/route.ts") == "not_determined"


def test_iron_login_helper_inside_a_wrapper_leaves_route_open(tmp_path: Path) -> None:
    """Same for a session written by a helper that a wrapper calls."""
    files, route_file, _ = OPEN_TWINS["iron_login_unresolved_redirect"]
    key = next(k for k in files if k.endswith("route.ts"))
    body = (
        files[key]
        .replace(
            "import { login } from '../../../lib/auth'",
            "import { setup } from '../../../lib/setup'",
        )
        .replace("POST()", "POST(req: Request)")
        .replace("  await login()\n", "  await setup(req)\n")
    )
    assert "setup(req)" in body and "login" not in body
    setup = (
        "import { login } from './auth'\n"
        "export async function setup(req: Request) {\n"
        "  await login()\n"
        "  return 1\n"
        "}\n"
    )
    changed = {**files, key: body, "lib/setup.ts": setup}
    assert _status(tmp_path, changed, route_file) == "not_determined"
