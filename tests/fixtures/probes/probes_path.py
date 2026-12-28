"""Path probes: documented grouping shapes. P[name] = (files, expected 'METHOD /path' list)."""

from __future__ import annotations

P: dict[str, tuple[dict[str, str], list[str]]] = {}


def go(name: str, imp: str, files: dict[str, str], want: list[str]) -> None:
    fs = {"go.mod": f"module example.com/app\n\ngo 1.22\n\nrequire {imp} v1.0.0\n"}
    fs.update(files)
    P["go-" + name] = fs, want


def ts(name: str, pkg: str, files: dict[str, str], want: list[str]) -> None:
    fs = {"package.json": f'{{"name":"app","type":"module","dependencies":{{"{pkg}":"^4.0.0"}}}}'}
    fs.update(files)
    P[name] = fs, want


GIN = "github.com/gin-gonic/gin"
G = f'import "{GIN}"\n'
H = "func list(c *gin.Context) {}\nfunc add(c *gin.Context) {}\n"
go(
    "gin-1-local",
    GIN,
    {
        "main.go": (
            f"package main\n{G}{H}func main() {{\n\tr := gin.Default()\n"
            f'\tv1 := r.Group("/v1")\n\t{{\n\t\tv1.GET("/users", list)\n\t}}\n\tr.Run()\n}}\n'
        )
    },
    ["GET /v1/users"],
)
go(
    "gin-2-func-same-file",
    GIN,
    {
        "main.go": (
            f"package main\n{G}{H}func main() {{\n\tr := gin.Default()\n"
            f'\tv1 := r.Group("/v1")\n\taddUsers(v1)\n\tr.Run()\n}}\n'
            f'func addUsers(rg *gin.RouterGroup) {{\n\tu := rg.Group("/users")\n'
            f'\tu.GET("/", list)\n\tu.POST("/new", add)\n}}\n'
        )
    },
    ["GET /v1/users", "POST /v1/users/new"],
)
go(
    "gin-3-func-other-pkg",
    GIN,
    {
        "main.go": (
            f'package main\nimport (\n\t"{GIN}"\n\t"example.com/app/users"\n)\nfunc main() {{\n'
            f'\tr := gin.Default()\n\tusers.Register(r.Group("/v1"))\n\tr.Run()\n}}\n'
        ),
        "users/users.go": (
            f"package users\n{G}{H}func Register(rg *gin.RouterGroup) "
            f'{{\n\trg.GET("/users", list)\n}}\n'
        ),
    },
    ["GET /v1/users"],
)
go(
    "gin-4-method-of-handler",
    GIN,
    {
        "main.go": (
            f'package main\nimport (\n\t"{GIN}"\n\t"example.com/app/users"\n)\nfunc main() {{\n'
            f'\tr := gin.Default()\n\tapi := r.Group("/api")\n\th := users.New()\n'
            f"\th.Register(api)\n\tr.Run()\n}}\n"
        ),
        "users/users.go": (
            f"package users\n{G}type Handler struct{{}}\nfunc New() *Handler "
            f"{{ return &Handler{{}} }}\nfunc (h *Handler) list(c *gin.Context) "
            f"{{}}\nfunc (h *Handler) Register(rg *gin.RouterGroup) "
            f'{{\n\trg.GET("/users", h.list)\n}}\n'
        ),
    },
    ["GET /api/users"],
)
go(
    "gin-5-struct-field",
    GIN,
    {
        "server.go": (
            f"package main\n{G}{H}type Server struct {{\n\trouter *gin.Engine\n"
            f"\tapi *gin.RouterGroup\n}}\nfunc main() {{\n\ts := &Server{{router: gin.New()}}\n"
            f'\ts.api = s.router.Group("/api")\n\ts.routes()\n\ts.router.Run()\n}}\n'
            f'func (s *Server) routes() {{\n\ts.api.GET("/users", list)\n}}\n'
        )
    },
    ["GET /api/users"],
)
go(
    "gin-6-returned-group",
    GIN,
    {
        "main.go": (
            f"package main\n{G}{H}func v1(r *gin.Engine) *gin.RouterGroup {{\n"
            f'\treturn r.Group("/v1")\n}}\nfunc main() {{\n\tr := gin.Default()\n\tg := v1(r)\n'
            f'\tg.GET("/users", list)\n\tr.Run()\n}}\n'
        )
    },
    ["GET /v1/users"],
)
go(
    "gin-7-interface-param",
    GIN,
    {
        "main.go": (
            f"package main\n{G}{H}func main() {{\n\tr := gin.Default()\n"
            f'\taddUsers(r.Group("/v1"))\n\tr.Run()\n}}\nfunc addUsers(rg gin.IRouter) {{\n'
            f'\trg.GET("/users", list)\n}}\n'
        )
    },
    ["GET /v1/users"],
)
ECHO = "github.com/labstack/echo/v4"
E = f'import "{ECHO}"\nfunc list(c echo.Context) error {{ return nil }}\n'
go(
    "echo-1-local",
    ECHO,
    {
        "main.go": (
            f'package main\n{E}func main() {{\n\te := echo.New()\n\tg := e.Group("/admin")\n'
            f'\tg.GET("/users", list)\n\te.Start(":1")\n}}\n'
        )
    },
    ["GET /admin/users"],
)
go(
    "echo-2-func",
    ECHO,
    {
        "main.go": (
            f'package main\n{E}func main() {{\n\te := echo.New()\n\tusers(e.Group("/admin"))\n'
            f'\te.Start(":1")\n}}\nfunc users(g *echo.Group) {{\n\tg.GET("/users", list)\n}}\n'
        )
    },
    ["GET /admin/users"],
)
CHI = "github.com/go-chi/chi/v5"
C = (
    f'import (\n\t"net/http"\n\t"{CHI}"\n)\n'
    f"func list(w http.ResponseWriter, r *http.Request) {{}}\n"
)
go(
    "chi-1-route-mount",
    CHI,
    {
        "main.go": (
            f"package main\n{C}func main() {{\n\tr := chi.NewRouter()\n"
            f'\tr.Route("/articles", func(r chi.Router) {{\n\t\tr.Get("/", list)\n'
            f'\t\tr.Route("/{{id}}", func(r chi.Router) {{ r.Get("/", list) }})\n\t}})\n'
            f'\tr.Mount("/admin", adminRouter())\n\thttp.ListenAndServe(":1", r)\n}}\n'
            f"func adminRouter() http.Handler {{\n\tr := chi.NewRouter()\n"
            f'\tr.Get("/accounts", list)\n\treturn r\n}}\n'
        )
    },
    ["GET /articles", "GET /articles/{id}", "GET /admin/accounts"],
)
go(
    "chi-2-func-param",
    CHI,
    {
        "main.go": (
            f"package main\n{C}func main() {{\n\tr := chi.NewRouter()\n"
            f'\tr.Route("/api", func(r chi.Router) {{ users(r) }})\n'
            f'\thttp.ListenAndServe(":1", r)\n}}\n'
            f'func users(r chi.Router) {{ r.Get("/users", list) }}\n'
        )
    },
    ["GET /api/users"],
)
STD = 'import "net/http"\nfunc list(w http.ResponseWriter, r *http.Request) {}\n'
go(
    "std-1-pattern",
    "example.com/x",
    {
        "main.go": (
            f"package main\n{STD}func main() {{\n\tmux := http.NewServeMux()\n"
            f'\tmux.HandleFunc("GET /users", list)\n\thttp.ListenAndServe(":1", mux)\n}}\n'
        )
    },
    ["GET /users"],
)
go(
    "std-2-stripprefix",
    "example.com/x",
    {
        "main.go": (
            f"package main\n{STD}func main() {{\n\tmux := http.NewServeMux()\n"
            f'\tapi := http.NewServeMux()\n\tapi.HandleFunc("GET /users", list)\n'
            f'\tmux.Handle("/api/", http.StripPrefix("/api", api))\n'
            f'\thttp.ListenAndServe(":1", mux)\n}}\n'
        )
    },
    ["GET /api/users"],
)
MUX = "github.com/gorilla/mux"
M = (
    f'import (\n\t"net/http"\n\t"{MUX}"\n)\n'
    f"func list(w http.ResponseWriter, r *http.Request) {{}}\n"
)
go(
    "mux-1-subrouter",
    MUX,
    {
        "main.go": (
            f"package main\n{M}func main() {{\n\tr := mux.NewRouter()\n"
            f'\ts := r.PathPrefix("/products").Subrouter()\n'
            f'\ts.HandleFunc("/all", list).Methods("GET")\n\thttp.ListenAndServe(":1", r)\n}}\n'
        )
    },
    ["GET /products/all"],
)
go(
    "mux-2-func",
    MUX,
    {
        "main.go": (
            f"package main\n{M}func main() {{\n\tr := mux.NewRouter()\n"
            f'\tproducts(r.PathPrefix("/products").Subrouter())\n'
            f'\thttp.ListenAndServe(":1", r)\n}}\nfunc products(r *mux.Router) {{\n'
            f'\tr.HandleFunc("/all", list).Methods("GET")\n}}\n'
        )
    },
    ["GET /products/all"],
)
FIB = "github.com/gofiber/fiber/v2"
F = f'import "{FIB}"\nfunc list(c *fiber.Ctx) error {{ return nil }}\n'
go(
    "fiber-1-local",
    FIB,
    {
        "main.go": (
            f"package main\n{F}func main() {{\n\tapp := fiber.New()\n"
            f'\tapi := app.Group("/api")\n\tv1 := api.Group("/v1")\n\tv1.Get("/list", list)\n'
            f'\tapp.Listen(":1")\n}}\n'
        )
    },
    ["GET /api/v1/list"],
)
go(
    "fiber-2-func",
    FIB,
    {
        "main.go": (
            f"package main\n{F}func main() {{\n\tapp := fiber.New()\n"
            f'\tusers(app.Group("/api"))\n\tapp.Listen(":1")\n}}\n'
            f'func users(r fiber.Router) {{\n\tr.Get("/users", list)\n}}\n'
        )
    },
    ["GET /api/users"],
)
HR = "github.com/julienschmidt/httprouter"
go(
    "httprouter-1",
    HR,
    {
        "main.go": (
            f'package main\nimport (\n\t"net/http"\n\t"{HR}"\n)\n'
            f"func Hello(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {{}}\n"
            f"func main() {{\n\trouter := httprouter.New()\n"
            f'\trouter.GET("/hello/:name", Hello)\n\thttp.ListenAndServe(":1", router)\n}}\n'
        )
    },
    ["GET /hello/:name"],
)

U = "async function list() { return [] }\n"
ts(
    "fastify-1-inline",
    "fastify",
    {
        "server.js": "import Fastify from 'fastify'\nconst fastify = Fastify()\n"
        + U
        + (
            "fastify.register(function (app, _, done) {\n"
            "  app.get('/users', list)\n  done()\n}, { prefix: '/v1' })\n"
            "fastify.listen({ port: 3000 })\n"
        )
    },
    ["GET /v1/users"],
)
ts(
    "fastify-2-require",
    "fastify",
    {
        "package.json": '{"name":"app","dependencies":{"fastify":"^5.0.0"}}',
        "server.js": (
            "const fastify = require('fastify')()\n"
            "fastify.register(require('./routes/v1/users'), { prefix: '/v1' })\n"
            "fastify.register(require('./routes/v2/users'), { prefix: '/v2' })\n"
            "fastify.listen({ port: 3000 })\n"
        ),
        "routes/v1/users.js": (
            "function handler_v1 (req, reply) { reply.send(1) }\n"
            "module.exports = function (fastify, opts, done) {\n"
            "  fastify.get('/user', handler_v1)\n  done()\n}\n"
        ),
        "routes/v2/users.js": (
            "function handler_v2 (req, reply) { reply.send(2) }\n"
            "module.exports = function (fastify, opts, done) {\n"
            "  fastify.get('/user', handler_v2)\n  done()\n}\n"
        ),
    },
    ["GET /v1/user", "GET /v2/user"],
)
ts(
    "fastify-3-import",
    "fastify",
    {
        "server.ts": (
            "import Fastify from 'fastify'\nimport users from './users'\n"
            "const app = Fastify()\napp.register(users, { prefix: '/users' })\n"
            "app.listen({ port: 3000 })\n"
        ),
        "users.ts": "import type { FastifyInstance } from 'fastify'\n"
        + U
        + (
            "export default async function users(app: FastifyInstance) {\n"
            "  app.get('/all', list)\n}\n"
        ),
    },
    ["GET /users/all"],
)
ts(
    "fastify-4-nested",
    "fastify",
    {
        "server.ts": (
            "import Fastify from 'fastify'\nimport { api } from './api'\n"
            "const app = Fastify()\napp.register(api, { prefix: '/api' })\n"
            "app.listen({ port: 3000 })\n"
        ),
        "api.ts": (
            "import type { FastifyInstance } from 'fastify'\nimport { users } from './users'\n"
            "export async function api(app: FastifyInstance) {\n"
            "  app.register(users, { prefix: '/users' })\n}\n"
        ),
        "users.ts": "import type { FastifyInstance } from 'fastify'\n"
        + U
        + "export async function users(app: FastifyInstance) {\n  app.get('/all', list)\n}\n",
    },
    ["GET /api/users/all"],
)
ts(
    "fastify-5-local-name",
    "fastify",
    {
        "server.js": "import Fastify from 'fastify'\nconst fastify = Fastify()\n"
        + U
        + (
            "async function routes (fastify, options) {\n"
            "  fastify.get('/users', list)\n}\n"
            "fastify.register(routes, { prefix: '/v1' })\n"
            "fastify.listen({ port: 3000 })\n"
        )
    },
    ["GET /v1/users"],
)
ts(
    "fastify-6-dynamic-import",
    "fastify",
    {
        "server.ts": (
            "import Fastify from 'fastify'\nconst app = Fastify()\n"
            "app.register(import('./users'), { prefix: '/users' })\n"
            "app.listen({ port: 3000 })\n"
        ),
        "users.ts": "import type { FastifyInstance } from 'fastify'\n"
        + U
        + (
            "export default async function users(app: FastifyInstance) {\n"
            "  app.get('/all', list)\n}\n"
        ),
    },
    ["GET /users/all"],
)

HO = "import { Hono } from 'hono'\n"
ts(
    "hono-1-one-file",
    "hono",
    {
        "index.ts": HO
        + (
            "const book = new Hono()\nbook.get('/', (c) => c.text('x'))\n"
            "book.get('/:id', (c) => c.text('y'))\nconst app = new Hono()\n"
            "app.route('/book', book)\nexport default app\n"
        )
    },
    ["GET /book", "GET /book/:id"],
)
ts(
    "hono-2-files",
    "hono",
    {
        "index.ts": HO
        + (
            "import authors from './authors'\nconst app = new Hono()\n"
            "app.route('/authors', authors)\nexport default app\n"
        ),
        "authors.ts": HO
        + (
            "const app = new Hono()\napp.get('/', (c) => c.json('list'))\n"
            "app.get('/:id', (c) => c.json('one'))\nexport default app\n"
        ),
    },
    ["GET /authors", "GET /authors/:id"],
)
ts(
    "hono-3-chained-files",
    "hono",
    {
        "index.ts": HO
        + (
            "import authors from './authors'\nimport books from './books'\n"
            "const app = new Hono().basePath('/api')\n"
            "const routes = app.route('/authors', authors).route('/books', books)\n"
            "export default app\nexport type AppType = typeof routes\n"
        ),
        "authors.ts": HO
        + (
            "const app = new Hono()\n  .get('/', (c) => c.json('list'))\n"
            "  .post('/', (c) => c.json('add'))\nexport default app\n"
        ),
        "books.ts": HO
        + "const app = new Hono().get('/:id', (c) => c.json('b'))\nexport default app\n",
    },
    ["GET /api/authors", "POST /api/authors", "GET /api/books/:id"],
)
ts(
    "hono-4-named-export",
    "hono",
    {
        "index.ts": HO
        + (
            "import { userRoutes } from './routes/users'\nconst app = new Hono()\n"
            "app.route('/users', userRoutes)\nexport default app\n"
        ),
        "routes/users.ts": HO
        + "export const userRoutes = new Hono()\nuserRoutes.get('/me', (c) => c.json('me'))\n",
    },
    ["GET /users/me"],
)
ts(
    "hono-5-nested-files",
    "hono",
    {
        "index.ts": HO
        + (
            "import api from './api'\nconst app = new Hono()\n"
            "app.route('/api', api)\nexport default app\n"
        ),
        "api.ts": HO
        + (
            "import users from './users'\nconst api = new Hono()\n"
            "api.route('/users', users)\nexport default api\n"
        ),
        "users.ts": HO
        + "const app = new Hono()\napp.get('/me', (c) => c.json('me'))\nexport default app\n",
    },
    ["GET /api/users/me"],
)
ts(
    "hono-6-openapi",
    "hono",
    {
        "package.json": (
            '{"name":"app","type":"module",'
            '"dependencies":{"hono":"^4.0.0","@hono/zod-openapi":"^0.18.0"}}'
        ),
        "index.ts": (
            "import { OpenAPIHono, createRoute, z } from '@hono/zod-openapi'\n"
            "const route = createRoute({ method: 'get', path: '/users/{id}', "
            "responses: { 200: { description: 'ok' } } })\n"
            "const app = new OpenAPIHono()\n"
            "app.openapi(route, (c) => c.json({ id: 1 }))\nexport default app\n"
        ),
    },
    ["GET /users/{id}"],
)
ts(
    "hono-7-factory-app",
    "hono",
    {
        "index.ts": (
            "import { createFactory } from 'hono/factory'\nconst factory = createFactory()\n"
            "const app = factory.createApp()\napp.get('/users', (c) => c.json('u'))\n"
            "export default app\n"
        )
    },
    ["GET /users"],
)
ts(
    "hono-8-named-handler",
    "hono",
    {
        "index.ts": HO
        + (
            "import users from './users'\nconst app = new Hono()\n"
            "app.route('/users', users)\nexport default app\n"
        ),
        "handlers.ts": "export const listUsers = (c) => c.json('u')\n",
        "users.ts": HO
        + (
            "import { listUsers } from './handlers'\nconst app = new Hono()\n"
            "app.get('/all', listUsers)\nexport default app\n"
        ),
    },
    ["GET /users/all"],
)
