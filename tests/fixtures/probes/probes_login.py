"""Login probes: documented login shapes, with open controls.

' = protected' means protected; ' = open' means not protected.
Unverified cookie checks expect 'open' (not protected).
"""

from __future__ import annotations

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


R = "app/api/items/route.ts"
PR = "GET /api/items = protected"
OP = "GET /api/items = open"
BODY = "  return Response.json([])\n}\n"

# ---------- Next.js
app(
    "next-1-verifySession-null",
    ["next"],
    {
        R: (
            "import { verifySession } from '@/app/lib/dal'\nexport async function GET() {\n"
            "  const session = await verifySession()\n  if (!session) {\n"
            "    return new Response(null, { status: 401 })\n  }\n"
        )
        + BODY,
        "app/lib/dal.ts": (
            "import 'server-only'\nimport { cookies } from 'next/headers'\n"
            "import { decrypt } from '@/app/lib/session'\n"
            "export async function verifySession() {\n"
            "  const cookie = (await cookies()).get('session')?.value\n"
            "  const session = await decrypt(cookie)\n  if (!session?.userId) {\n"
            "    return null\n  }\n  return { isAuth: true, userId: session.userId }\n}\n"
        ),
        "app/lib/session.ts": (
            "import { jwtVerify } from 'jose'\n"
            "export async function decrypt(session: string | undefined = '') {\n  try {\n"
            "    const { payload } = await jwtVerify(session, key, { algorithms: ['HS256'] })\n"
            "    return payload\n  } catch (error) {\n"
            "    console.log('Failed to verify session')\n  }\n}\n"
        ),
    },
    [PR],
)
# Unverified cookie check (no decrypt/verify) must expect not protected
app(
    "next-2-dal-redirect",
    ["next"],
    {
        R: (
            "import { verifySession } from '@/app/lib/dal'\nexport async function GET() {\n"
            "  await verifySession()\n"
        )
        + BODY,
        "app/lib/dal.ts": (
            "import { cookies } from 'next/headers'\n"
            "import { redirect } from 'next/navigation'\nimport { cache } from 'react'\n"
            "export const verifySession = cache(async () => {\n"
            "  const cookie = (await cookies()).get('session')?.value\n  if (!cookie) {\n"
            "    redirect('/login')\n  }\n  return { userId: cookie }\n})\n"
        ),
    },
    [OP],
)
app(
    "next-3-authjs-auth",
    ["next", "next-auth"],
    {
        "auth.ts": (
            "import NextAuth from 'next-auth'\n"
            "import GitHub from 'next-auth/providers/github'\nexport const { "
            "handlers, signIn, signOut, auth } = NextAuth({ providers: [GitHub] "
            "})\n"
        ),
        R: (
            "import { auth } from '@/auth'\nexport async function GET() {\n"
            "  const session = await auth()\n"
            "  if (!session) return Response.json({ message: 'no' }, { status: 401 })\n"
        )
        + BODY,
    },
    [PR],
)
app(
    "next-4-authjs-wrapper",
    ["next", "next-auth"],
    {
        "auth.ts": (
            "import NextAuth from 'next-auth'\n"
            "export const { handlers, auth } = NextAuth({ providers: [] })\n"
        ),
        R: (
            "import { auth } from '@/auth'\nimport { NextResponse } from 'next/server'\n"
            "export const GET = auth(function GET(req) {\n"
            "  if (req.auth) return NextResponse.json(req.auth)\n"
            "  return NextResponse.json({ message: 'Not authenticated' }, { status: 401 })\n"
            "})\n"
        ),
    },
    [PR],
)
app(
    "next-5-getServerSession",
    ["next", "next-auth"],
    {
        R: (
            "import { getServerSession } from 'next-auth'\n"
            "import { NextResponse } from 'next/server'\n"
            "import { authOptions } from '@/lib/auth'\nexport async function GET() {\n"
            "  const session = await getServerSession(authOptions)\n  if (!session) {\n"
            "    return NextResponse.json({ error: 'x' }, { status: 401 })\n  }\n"
        )
        + BODY,
        "lib/auth.ts": "export const authOptions = { providers: [] }\n",
    },
    [PR],
)
app(
    "next-6-clerk-userId",
    ["next", "@clerk/nextjs"],
    {
        R: (
            "import { auth } from '@clerk/nextjs/server'\nexport async function GET() {\n"
            "  const { userId } = await auth()\n  if (!userId) {\n"
            "    return new Response('Unauthorized', { status: 401 })\n  }\n"
        )
        + BODY
    },
    [PR],
)
app(
    "next-7-supabase-getUser",
    ["next", "@supabase/ssr"],
    {
        R: (
            "import { createClient } from '@/lib/supabase'\nexport async function GET() {\n"
            "  const supabase = await createClient()\n"
            "  const { data: { user } } = await supabase.auth.getUser()\n  if (!user) {\n"
            "    return new Response('no', { status: 401 })\n  }\n"
        )
        + BODY,
        "lib/supabase.ts": (
            "import { createServerClient } from '@supabase/ssr'\n"
            "import { cookies } from 'next/headers'\n"
            "export async function createClient() {\n"
            "  const store = await cookies()\n  return "
            "createServerClient(process.env.URL!, process.env.KEY!, { cookies: { "
            "getAll() { return store.getAll() } } })\n}\n"
        ),
    },
    [PR],
)
app(
    "next-8-betterauth",
    ["next", "better-auth"],
    {
        "lib/auth.ts": (
            "import { betterAuth } from 'better-auth'\n"
            "export const auth = betterAuth({ emailAndPassword: { enabled: true } })\n"
        ),
        R: (
            "import { auth } from '@/lib/auth'\nimport { headers } from 'next/headers'\n"
            "export async function GET() {\n"
            "  const session = await auth.api.getSession({ headers: await headers() })\n"
            "  if (!session) return new Response('no', { status: 401 })\n"
        )
        + BODY,
    },
    [PR],
)
# Unverified cookie check in middleware must expect not protected
app(
    "next-9-middleware-cookie",
    ["next"],
    {
        "middleware.ts": (
            "import { NextResponse } from 'next/server'\n"
            "import type { NextRequest } from 'next/server'\n"
            "export function middleware(request: NextRequest) {\n"
            "  if (!request.cookies.get('session')) {\n"
            "    return NextResponse.redirect(new URL('/login', request.url))\n  }\n"
            "  return NextResponse.next()\n}\n"
            "export const config = { matcher: '/api/:path*' }\n"
        ),
        R: "export async function GET() {\n" + BODY,
    },
    [OP],
)
app(
    "next-10-clerk-middleware",
    ["next", "@clerk/nextjs"],
    {
        "middleware.ts": (
            "import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server'\n"
            "const isProtected = createRouteMatcher(['/api/(.*)'])\n"
            "export default clerkMiddleware(async (auth, req) => {\n"
            "  if (isProtected(req)) await auth.protect()\n})\n"
            "export const config = { matcher: ['/(api|trpc)(.*)'] }\n"
        ),
        R: "export async function GET() {\n" + BODY,
    },
    [PR],
)
app(
    "next-11-hof-wrapper",
    ["next", "next-auth"],
    {
        "auth.ts": (
            "import NextAuth from 'next-auth'\n"
            "export const { auth } = NextAuth({ providers: [] })\n"
        ),
        "lib/with-auth.ts": (
            "import { auth } from '@/auth'\n"
            "export function withAuth(handler: any) {\n"
            "  return async (req: Request, ctx: any) => {\n    const session = await auth()\n"
            "    if (!session) return new Response('no', { status: 401 })\n"
            "    return handler(req, ctx)\n  }\n}\n"
        ),
        R: (
            "import { withAuth } from '@/lib/with-auth'\n"
            "export const GET = withAuth(async () => {\n  return Response.json([])\n})\n"
        ),
    },
    [PR],
)
app(
    "next-x-open-optional",
    ["next", "next-auth"],
    {
        "auth.ts": (
            "import NextAuth from 'next-auth'\n"
            "export const { auth } = NextAuth({ providers: [] })\n"
        ),
        R: (
            "import { auth } from '@/auth'\nexport async function GET() {\n"
            "  const session = await auth()\n"
            "  return Response.json({ name: session?.user?.name ?? null })\n}\n"
        ),
    },
    [OP],
)
app("next-x-open-plain", ["next"], {R: "export async function GET() {\n" + BODY}, [OP])

# ---------- Hono
HO = "import { Hono } from 'hono'\n"
T = "app.get('/items', (c) => c.json([]))\nexport default app\n"
HP = ["GET /items = protected"]
app(
    "hono-1-jwt",
    ["hono"],
    {
        "index.ts": HO
        + (
            "import { jwt } from 'hono/jwt'\nconst app = new Hono()\n"
            "app.use('/items/*', jwt({ secret: 'it-is-very-secret', alg: 'HS256' "
            "}))\n"
        )
        + T
    },
    HP,
)
app(
    "hono-2-bearer",
    ["hono"],
    {
        "index.ts": HO
        + (
            "import { bearerAuth } from 'hono/bearer-auth'\n"
            "const app = new Hono()\n"
            "app.use('/items/*', bearerAuth({ token: 'honoiscool' }))\n"
        )
        + T
    },
    HP,
)
app(
    "hono-3-basic",
    ["hono"],
    {
        "index.ts": HO
        + (
            "import { basicAuth } from 'hono/basic-auth'\nconst app = new Hono()\n"
            "app.use('/items/*', basicAuth({ username: 'hono', password: "
            "'acoolproject' }))\n"
        )
        + T
    },
    HP,
)
app(
    "hono-4-route-arg",
    ["hono"],
    {
        "index.ts": HO
        + (
            "import { bearerAuth } from 'hono/bearer-auth'\n"
            "const token = 'honoiscool'\nconst app = new Hono()\n"
            "app.get('/items', bearerAuth({ token }), (c) => c.json([]))\n"
            "export default app\n"
        )
    },
    HP,
)
app(
    "hono-5-createMiddleware-throw",
    ["hono"],
    {
        "index.ts": HO
        + (
            "import { createMiddleware } from 'hono/factory'\n"
            "import { HTTPException } from 'hono/http-exception'\n"
            "const requireUser = createMiddleware(async (c, next) => {\n"
            "  const token = c.req.header('Authorization')\n  if (!token) throw "
            "new HTTPException(401, { message: 'Unauthorized' })\n  await next()\n"
            "})\nconst app = new Hono()\napp.use('*', requireUser)\n"
        )
        + T
    },
    HP,
)
app(
    "hono-6-betterauth-var",
    ["hono", "better-auth"],
    {
        "auth.ts": "import { betterAuth } from 'better-auth'\nexport const auth = betterAuth({})\n",
        "index.ts": HO
        + (
            "import { auth } from './auth'\nconst app = new Hono()\n"
            "app.use('*', async (c, next) => {\n  const session = await "
            "auth.api.getSession({ headers: c.req.raw.headers })\n"
            "  if (!session) {\n    c.set('user', null)\n    return next()\n  }\n"
            "  c.set('user', session.user)\n  return next()\n})\n"
            "app.get('/items', (c) => {\n  const user = c.get('user')\n"
            "  if (!user) return c.body(null, 401)\n  return c.json([])\n})\n"
            "export default app\n"
        ),
    },
    HP,
)
app(
    "hono-7-mounted-sub-guard",
    ["hono"],
    {
        "index.ts": HO
        + (
            "import { jwt } from 'hono/jwt'\nimport items from './items'\n"
            "const app = new Hono()\n"
            "app.use('/api/*', jwt({ secret: 's', alg: 'HS256' }))\n"
            "app.route('/api/items', items)\nexport default app\n"
        ),
        "items.ts": HO
        + "const app = new Hono()\napp.get('/', (c) => c.json([]))\nexport default app\n",
    },
    ["GET /api/items = protected"],
)
app(
    "hono-8-clerk",
    ["hono", "@hono/clerk-auth"],
    {
        "index.ts": HO
        + (
            "import { clerkMiddleware, getAuth } from '@hono/clerk-auth'\n"
            "const app = new Hono()\napp.use('*', clerkMiddleware())\n"
            "app.get('/items', (c) => {\n  const auth = getAuth(c)\n"
            "  if (!auth?.userId) return c.json({ message: 'no' }, 401)\n"
            "  return c.json([])\n})\nexport default app\n"
        )
    },
    HP,
)
app(
    "hono-x-open-late",
    ["hono"],
    {
        "index.ts": HO
        + (
            "import { jwt } from 'hono/jwt'\nconst app = new Hono()\n"
            "app.get('/items', (c) => c.json([]))\n"
            "app.use('/items/*', jwt({ secret: 's', alg: 'HS256' }))\n"
            "export default app\n"
        )
    },
    ["GET /items = open"],
)

# ---------- NestJS
CT = "import { Controller, Get, UseGuards } from '@nestjs/common'\n"
N = ["@nestjs/core", "@nestjs/common", "@nestjs/passport"]
NP = ["GET /cats = protected"]
JG = (
    "import { Injectable } from '@nestjs/common'\n"
    "import { AuthGuard } from '@nestjs/passport'\n@Injectable()\n"
    "export class JwtAuthGuard extends AuthGuard('jwt') {}\n"
)
MAIN = (
    "import { NestFactory } from '@nestjs/core'\nimport { AppModule } from './app.module'\n"
    "async function bootstrap() {\n  const app = await NestFactory.create(AppModule)\n"
    "  await app.listen(3000)\n}\nbootstrap()\n"
)
CAT = (
    "@Controller('cats')\nexport class CatsController {\n  %s\n  @Get()\n"
    "  findAll() { return [] }\n}\n"
)
MOD = (
    "import { Module } from '@nestjs/common'\n"
    "import { CatsController } from './cats.controller'\n"
    "@Module({ controllers: [CatsController] })\nexport class AppModule {}\n"
)


def nest(
    name: str,
    ctrl: str,
    extra: dict[str, str] | None = None,
    want: list[str] = NP,
    mod: str = MOD,
    main: str = MAIN,
) -> None:
    app(
        name,
        N,
        {
            "src/main.ts": main,
            "src/app.module.ts": mod,
            "src/cats.controller.ts": ctrl,
            **(extra or {}),
        },
        want,
    )


nest(
    "nest-1-passport-inline",
    CT + "import { AuthGuard } from '@nestjs/passport'\n" + CAT % "@UseGuards(AuthGuard('jwt'))",
)
nest(
    "nest-2-jwt-subclass",
    CT + "import { JwtAuthGuard } from './jwt-auth.guard'\n" + CAT % "@UseGuards(JwtAuthGuard)",
    {"src/jwt-auth.guard.ts": JG},
)
CUSTOM = (
    "import { CanActivate, ExecutionContext, Injectable, "
    "UnauthorizedException } from '@nestjs/common'\n"
    "import { JwtService } from '@nestjs/jwt'\n@Injectable()\n"
    "export class AuthGuard implements CanActivate {\n"
    "  constructor(private jwtService: JwtService) {}\n"
    "  async canActivate(context: ExecutionContext): Promise<boolean> {\n"
    "    const request = context.switchToHttp().getRequest()\n"
    "    const token = request.headers.authorization?.split(' ')[1]\n"
    "    if (!token) {\n      throw new UnauthorizedException()\n    }\n"
    "    try {\n"
    "      request['user'] = await this.jwtService.verifyAsync(token)\n"
    "    } catch {\n      throw new UnauthorizedException()\n    }\n"
    "    return true\n  }\n}\n"
)
nest(
    "nest-3-custom-canActivate",
    CT + "import { AuthGuard } from './auth.guard'\n@UseGuards(AuthGuard)\n" + CAT % "",
    {"src/auth.guard.ts": CUSTOM},
)
GMOD = (
    "import { Module } from '@nestjs/common'\n"
    "import { APP_GUARD } from '@nestjs/core'\n"
    "import { CatsController } from './cats.controller'\n"
    "import { JwtAuthGuard } from './jwt-auth.guard'\n@Module({ "
    "controllers: [CatsController], providers: [{ provide: APP_GUARD, "
    "useClass: JwtAuthGuard }] })\nexport class AppModule {}\n"
)
nest("nest-4-app-guard", CT + CAT % "", {"src/jwt-auth.guard.ts": JG}, mod=GMOD)
PUBG = (
    "import { ExecutionContext, Injectable, SetMetadata } from "
    "'@nestjs/common'\nimport { Reflector } from '@nestjs/core'\n"
    "import { AuthGuard } from '@nestjs/passport'\n"
    "export const IS_PUBLIC_KEY = 'isPublic'\n"
    "export const Public = () => SetMetadata(IS_PUBLIC_KEY, true)\n"
    "@Injectable()\nexport class JwtAuthGuard extends AuthGuard('jwt') {\n"
    "  constructor(private reflector: Reflector) { super() }\n"
    "  canActivate(context: ExecutionContext) {\n    const isPublic = "
    "this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, "
    "[context.getHandler(), context.getClass()])\n"
    "    if (isPublic) return true\n    return super.canActivate(context)\n"
    "  }\n}\n"
)
nest(
    "nest-5-app-guard-public",
    CT
    + (
        "import { Public } from './jwt-auth.guard'\n@Controller('cats')\n"
        "export class CatsController {\n  @Get()\n  findAll() { return [] }\n"
        "  @Public()\n  @Get('open')\n  open() { return [] }\n}\n"
    ),
    {"src/jwt-auth.guard.ts": PUBG},
    ["GET /cats = protected", "GET /cats/open = open"],
    mod=GMOD,
)
nest(
    "nest-6-useGlobalGuards",
    CT + CAT % "",
    {"src/jwt-auth.guard.ts": JG},
    main=MAIN.replace(
        "  await app.listen", "  app.useGlobalGuards(new JwtAuthGuard())\n  await app.listen"
    ).replace(
        "import { AppModule",
        "import { JwtAuthGuard } from './jwt-auth.guard'\nimport { AppModule",
    ),
)
nest(
    "nest-7-composed-decorator",
    CT + "import { Auth } from './auth.decorator'\n" + CAT % "@Auth('admin')",
    {
        "src/jwt-auth.guard.ts": JG,
        "src/auth.decorator.ts": (
            "import { applyDecorators, SetMetadata, UseGuards } from "
            "'@nestjs/common'\nimport { JwtAuthGuard } from './jwt-auth.guard'\n"
            "export function Auth(...roles: string[]) {\n  return "
            "applyDecorators(SetMetadata('roles', roles), "
            "UseGuards(JwtAuthGuard))\n}\n"
        ),
    },
)
nest(
    "nest-8-base-controller",
    CT
    + (
        "import { Base } from './base'\n@Controller('cats')\n"
        "export class CatsController extends Base {\n  @Get()\n"
        "  findAll() { return [] }\n}\n"
    ),
    {
        "src/jwt-auth.guard.ts": JG,
        "src/base.ts": (
            "import { UseGuards } from '@nestjs/common'\n"
            "import { JwtAuthGuard } from './jwt-auth.guard'\n@UseGuards(JwtAuthGuard)\n"
            "export class Base {}\n"
        ),
    },
)
nest(
    "nest-x-open-throttler",
    CT
    + "import { ThrottlerGuard } from '@nestjs/throttler'\n"
    + CAT % "@UseGuards(ThrottlerGuard)",
    want=["GET /cats = open"],
)
nest(
    "nest-x-open-named-guard",
    CT + "import { AuthGuard } from './auth.guard'\n" + CAT % "@UseGuards(AuthGuard)",
    {
        "src/auth.guard.ts": (
            "import { CanActivate, Injectable } from '@nestjs/common'\n"
            "@Injectable()\nexport class AuthGuard implements CanActivate {\n"
            "  canActivate() { return true }\n}\n"
        )
    },
    ["GET /cats = open"],
)


# ---------- Go
def go(name: str, imp: str, code: str, want: list[str]) -> None:
    P["go-" + name] = (
        {
            "go.mod": f"module example.com/app\n\ngo 1.22\n\nrequire {imp} v1.0.0\n",
            "main.go": "package main\n" + code,
        },
        want,
    )


GI = (
    'import (\n\t"net/http"\n\t"github.com/gin-gonic/gin"\n)\n'
    "func list(c *gin.Context) { c.JSON(200, 1) }\n"
)
GP = ["GET /items = protected"]
go(
    "1-gin-basicauth",
    "github.com/gin-gonic/gin",
    GI
    + (
        "func main() {\n\tr := gin.Default()\n"
        '\ta := r.Group("/", gin.BasicAuth(gin.Accounts{"foo": "bar"}))\n'
        '\ta.GET("/items", list)\n\tr.Run()\n}\n'
    ),
    GP,
)
MW = (
    "func AuthRequired() gin.HandlerFunc {\n\treturn func(c *gin.Context) {\n"
    '\t\tif c.GetHeader("Authorization") == "" {\n'
    "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n\t\t\treturn\n\t\t}\n\t\tc.Next()\n\t}\n"
    "}\n"
)
go(
    "2-gin-use",
    "github.com/gin-gonic/gin",
    GI
    + MW
    + (
        'func main() {\n\tr := gin.Default()\n\ta := r.Group("/")\n'
        '\ta.Use(AuthRequired())\n\ta.GET("/items", list)\n\tr.Run()\n}\n'
    ),
    GP,
)
go(
    "3-gin-oddname",
    "github.com/gin-gonic/gin",
    GI
    + MW.replace("AuthRequired", "SignedIn")
    + (
        "func main() {\n\tr := gin.Default()\n\tr.Use(SignedIn())\n"
        '\tr.GET("/items", list)\n\tr.Run()\n}\n'
    ),
    GP,
)
CI = (
    'import (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n%s)\n'
    "func list(w http.ResponseWriter, r *http.Request) {}\n"
)
CMW = (
    "func LoggedIn(next http.Handler) http.Handler {\n"
    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
    '\t\tif r.Header.Get("Authorization") == "" {\n'
    '\t\t\thttp.Error(w, "no", http.StatusUnauthorized)\n\t\t\treturn\n\t\t}\n'
    "\t\tnext.ServeHTTP(w, r)\n\t})\n}\n"
)
go(
    "4-chi-jwtauth",
    "github.com/go-chi/chi/v5",
    CI % '\t"github.com/go-chi/jwtauth/v5"\n'
    + (
        "var tokenAuth *jwtauth.JWTAuth\nfunc main() {\n"
        "\tr := chi.NewRouter()\n\tr.Group(func(r chi.Router) {\n"
        "\t\tr.Use(jwtauth.Verifier(tokenAuth))\n"
        "\t\tr.Use(jwtauth.Authenticator(tokenAuth))\n"
        '\t\tr.Get("/items", list)\n\t})\n\thttp.ListenAndServe(":1", r)\n}\n'
    ),
    GP,
)
go(
    "5-chi-custom",
    "github.com/go-chi/chi/v5",
    CI % ""
    + CMW
    + (
        "func main() {\n\tr := chi.NewRouter()\n\tr.Use(LoggedIn)\n"
        '\tr.Get("/items", list)\n\thttp.ListenAndServe(":1", r)\n}\n'
    ),
    GP,
)
go(
    "6-chi-with",
    "github.com/go-chi/chi/v5",
    CI % ""
    + CMW
    + (
        "func main() {\n\tr := chi.NewRouter()\n"
        '\tr.With(LoggedIn).Get("/items", list)\n'
        '\thttp.ListenAndServe(":1", r)\n}\n'
    ),
    GP,
)
SI = 'import "net/http"\nfunc list(w http.ResponseWriter, r *http.Request) {}\n'
go(
    "7-std-wrap-route",
    "example.com/x",
    SI
    + CMW
    + (
        "func main() {\n\tmux := http.NewServeMux()\n"
        '\tmux.Handle("GET /items", LoggedIn(http.HandlerFunc(list)))\n'
        '\thttp.ListenAndServe(":1", mux)\n}\n'
    ),
    GP,
)
go(
    "8-std-wrap-server",
    "example.com/x",
    SI
    + CMW
    + (
        "func main() {\n\tmux := http.NewServeMux()\n"
        '\tmux.HandleFunc("GET /items", list)\n'
        '\thttp.ListenAndServe(":1", LoggedIn(mux))\n}\n'
    ),
    GP,
)
go(
    "9-echo-jwt",
    "github.com/labstack/echo/v4",
    (
        'import (\n\t"github.com/labstack/echo/v4"\n'
        '\techojwt "github.com/labstack/echo-jwt/v4"\n)\n'
        "func list(c echo.Context) error { return nil }\nfunc main() {\n\te := echo.New()\n"
        '\te.Use(echojwt.JWT([]byte("secret")))\n\te.GET("/items", list)\n\te.Start(":1")\n}\n'
    ),
    GP,
)
go(
    "x-open-verifier-only",
    "github.com/go-chi/chi/v5",
    CI % '\t"github.com/go-chi/jwtauth/v5"\n'
    + (
        "var tokenAuth *jwtauth.JWTAuth\nfunc main() {\n"
        "\tr := chi.NewRouter()\n\tr.Use(jwtauth.Verifier(tokenAuth))\n"
        '\tr.Get("/items", list)\n\thttp.ListenAndServe(":1", r)\n}\n'
    ),
    ["GET /items = open"],
)
go(
    "x-open-session-loader",
    "github.com/gin-gonic/gin",
    GI
    + (
        "func SessionLoader() gin.HandlerFunc {\n"
        '\treturn func(c *gin.Context) {\n\t\tc.Set("lang", "en")\n'
        "\t\tc.Next()\n\t}\n}\nfunc main() {\n\tr := gin.Default()\n"
        '\tr.Use(SessionLoader())\n\tr.GET("/items", list)\n\tr.Run()\n}\n'
    ),
    ["GET /items = open"],
)
