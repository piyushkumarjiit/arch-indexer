"""Additional Next.js login probes.

Unverified cookie check (c-req-cookies) expects 'open' (not protected).
"""

from __future__ import annotations

import sys
from pathlib import Path

_PROBES_DIR = str(Path(__file__).resolve().parent)
if _PROBES_DIR not in sys.path:
    sys.path.insert(0, _PROBES_DIR)

from probes_login import BODY, OP, PR, R  # noqa: E402

P: dict[str, tuple[dict[str, str], list[str]]] = {}


def app(name: str, deps: list[str], files: dict[str, str], want: list[str]) -> None:
    d = ",".join(f'"{x}":"^1.0.0"' for x in deps)
    fs = {
        "package.json": f'{{"name":"app","type":"module","dependencies":{{{d}}}}}',
        "tsconfig.json": (
            '{"compilerOptions":{"baseUrl":".","paths":{"@/*":["./*"]},'
            '"experimentalDecorators":true}}'
        ),
    }
    fs.update(files)
    P[name] = fs, want


A = {
    "auth.ts": (
        "import NextAuth from 'next-auth'\nexport const { auth } = NextAuth({ providers: [] })\n"
    )
}
D = ["next", "next-auth"]
H = (
    "import { auth } from '@/auth'\nimport { NextResponse } from 'next/server'\n"
    "export async function GET() {\n"
)
E401 = "    return NextResponse.json({ error: 'x' }, { status: 401 })\n  }\n"

app(
    "a-user",
    D,
    {**A, R: H + "  const session = await auth()\n  if (!session?.user) {\n" + E401 + BODY},
    [PR],
)
app(
    "a-user-id",
    D,
    {**A, R: H + "  const session = await auth()\n  if (!session?.user?.id) {\n" + E401 + BODY},
    [PR],
)
app(
    "a-email-or",
    D,
    {
        **A,
        R: H + "  const session = await auth()\n  if (!session || !session.user) {\n" + E401 + BODY,
    },
    [PR],
)
app(
    "a-try",
    D,
    {
        **A,
        R: H
        + (
            "  try {\n    const session = await auth()\n    if (!session?.user) {\n"
            "      return NextResponse.json({ error: 'x' }, { status: 401 })\n"
            "    }\n    return NextResponse.json([])\n  } catch (e) {\n"
            "    return NextResponse.json({ error: 'x' }, { status: 500 })\n  }\n"
            "}\n"
        ),
    },
    [PR],
)
app(
    "a-throw-try",
    D,
    {
        **A,
        R: H
        + (
            "  try {\n    const session = await auth()\n"
            "    if (!session) throw new Error('Unauthorized')\n"
            "    return NextResponse.json([])\n  } catch (e) {\n"
            "    return NextResponse.json({ error: 'x' }, { status: 500 })\n  }\n"
            "}\n"
        ),
    },
    [PR],
)
app(
    "a-helper-null",
    D,
    {
        **A,
        "lib/user.ts": (
            "import { auth } from '@/auth'\n"
            "export async function getCurrentUser() {\n  const session = await auth()\n"
            "  return session?.user\n}\n"
        ),
        R: (
            "import { getCurrentUser } from '@/lib/user'\n"
            "import { NextResponse } from 'next/server'\nexport async function GET() {\n"
            "  const user = await getCurrentUser()\n  if (!user) {\n"
        )
        + E401
        + BODY,
    },
    [PR],
)
app(
    "a-helper-db",
    D,
    {
        **A,
        "lib/user.ts": (
            "import { auth } from '@/auth'\nimport { db } from '@/lib/db'\n"
            "export async function getCurrentUser() {\n  const session = await auth()\n"
            "  if (!session?.user?.email) return null\n"
            "  return db.user.findUnique({ where: { email: session.user.email } })\n}\n"
        ),
        "lib/db.ts": (
            "import { PrismaClient } from '@prisma/client'\nexport const db = new PrismaClient()\n"
        ),
        R: (
            "import { getCurrentUser } from '@/lib/user'\n"
            "import { NextResponse } from 'next/server'\nexport async function GET() {\n"
            "  const user = await getCurrentUser()\n  if (!user) {\n"
        )
        + E401
        + BODY,
    },
    [PR],
)
app(
    "a-helper-throw",
    D,
    {
        **A,
        "lib/user.ts": (
            "import { auth } from '@/auth'\n"
            "export async function requireUser() {\n  const session = await auth()\n"
            "  if (!session?.user) throw new Error('Unauthorized')\n  return session.user\n}\n"
        ),
        R: (
            "import { requireUser } from '@/lib/user'\nexport async function GET() {\n"
            "  const user = await requireUser()\n"
        )
        + BODY,
    },
    [PR],
)
SB = (
    "import { createClient } from '@/utils/supabase/server'\n"
    "import { NextResponse } from 'next/server'\nexport async function GET() {\n"
    "  const supabase = await createClient()\n"
)
SL = {
    "utils/supabase/server.ts": (
        "import { createServerClient } from '@supabase/ssr'\n"
        "import { cookies } from 'next/headers'\n"
        "export async function createClient() {\n"
        "  const cookieStore = await cookies()\n  return "
        "createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, "
        "process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, { cookies: { getAll() { "
        "return cookieStore.getAll() } } })\n}\n"
    )
}
S = ["next", "@supabase/ssr"]
app(
    "s-user",
    S,
    {
        **SL,
        R: SB
        + "  const { data: { user } } = await supabase.auth.getUser()\n  if (!user) {\n"
        + E401
        + BODY,
    },
    [PR],
)
app(
    "s-error-or",
    S,
    {
        **SL,
        R: SB
        + (
            "  const { data: { user }, error } = await supabase.auth.getUser()\n"
            "  if (error || !user) {\n"
        )
        + E401
        + BODY,
    },
    [PR],
)
app(
    "s-data-user",
    S,
    {
        **SL,
        R: SB
        + "  const { data, error } = await supabase.auth.getUser()\n  if (error || !data?.user) {\n"
        + E401
        + BODY,
    },
    [PR],
)
app(
    "c-jwt-cookie",
    ["next", "jose"],
    {
        R: (
            "import { cookies } from 'next/headers'\nimport { jwtVerify } from 'jose'\n"
            "import { NextResponse } from 'next/server'\nexport async function GET() {\n"
            "  const token = (await cookies()).get('token')?.value\n  if (!token) {\n"
        )
        + E401
        + "  await jwtVerify(token, new TextEncoder().encode('k'))\n"
        + BODY
    },
    [PR],
)
# Unverified cookie check (no signature/session verification) must expect not protected
app(
    "c-req-cookies",
    ["next"],
    {
        R: (
            "import { NextRequest, NextResponse } from 'next/server'\n"
            "export async function GET(request: NextRequest) {\n"
            "  const token = request.cookies.get('token')?.value\n  if (!token) {\n"
        )
        + E401
        + BODY
    },
    [OP],
)
app(
    "c-header",
    ["next"],
    {
        R: (
            "import { NextRequest, NextResponse } from 'next/server'\n"
            "export async function GET(request: NextRequest) {\n"
            "  const h = request.headers.get('authorization')\n"
            "  if (h !== `Bearer ${process.env.CRON_SECRET}`) {\n"
        )
        + E401
        + BODY
    },
    [PR],
)
app(
    "i-iron",
    ["next", "iron-session"],
    {
        R: (
            "import { getIronSession } from 'iron-session'\n"
            "import { cookies } from 'next/headers'\n"
            "export async function GET() {\n  const session = await "
            "getIronSession(await cookies(), { password: 'x', cookieName: 'y' })\n"
            "  if (!session.userId) {\n"
            "    return new Response('no', { status: 401 })\n  }\n"
        )
        + BODY
    },
    [PR],
)
app(
    "p-pages-api",
    D,
    {
        "lib/auth.ts": "export const authOptions = { providers: [] }\n",
        "pages/api/items.ts": (
            "import { getServerSession } from 'next-auth/next'\n"
            "import { authOptions } from '@/lib/auth'\n"
            "export default async function handler(req, res) {\n"
            "  const session = await getServerSession(req, res, authOptions)\n"
            "  if (!session) {\n    res.status(401).json({ message: 'no' })\n    return\n  }\n"
            "  res.json([])\n}\n"
        ),
    },
    ["ANY /api/items = protected"],
)
app(
    "x-open-supabase-anon",
    S,
    {
        **SL,
        R: SB
        + (
            "  const { data: { user } } = await supabase.auth.getUser()\n"
            "  return NextResponse.json({ name: user?.email ?? null })\n}\n"
        ),
    },
    [OP],
)
app(
    "m-chain-map",
    D,
    {
        **A,
        "middleware.ts": (
            "import { auth } from '@/auth'\nexport default auth((req) => {\n"
            "  if (!req.auth) {\n"
            "    return Response.redirect(new URL('/login', req.nextUrl.origin))\n  }\n})\n"
            "export const config = { matcher: ['/api/:path*'] }\n"
        ),
        R: "export async function GET() {\n" + BODY,
    },
    [PR],
)
