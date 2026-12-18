"""Tests for PR-11b: file_router primitive and SvelteKit, Nuxt/Nitro, Remix, and tRPC packs."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.route_rules import DeclarativeRouteSource
from arch_indexer.store import IndexStore


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _extract(
    repo: Path, file_paths: list[str], symbols: list[tuple[str, str, str]] = ()
) -> list[dict]:
    store = IndexStore(":memory:")
    try:
        with store.conn:
            for fp in file_paths:
                store.conn.execute(
                    "INSERT INTO files (path, language, sha256, line_count, module, tier) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (fp, "typescript", "deadbeef", 10, fp, "tree_sitter"),
                )
            for fq, name, fp in symbols:
                store.conn.execute(
                    "INSERT INTO symbols "
                    "(fqname, name, kind, file_path, start_line, end_line, body_sha256) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (fq, name, "function", fp, 1, 5, "deadbeef"),
                )
        return DeclarativeRouteSource().extract_routes(repo, store.conn, [])
    finally:
        store.close()


def test_sveltekit_server_routes_and_params(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "package.json", json.dumps({"dependencies": {"@sveltejs/kit": "^2.0.0"}}))
    f1 = "src/routes/(app)/users/[id]/+server.ts"
    f2 = "src/routes/docs/[...slug]/+server.js"
    f3 = "src/routes/users/+page.svelte"
    _write(
        repo / f1,
        "export async function GET({ params }) { return new Response(params.id); }\n"
        "export const DELETE = async () => new Response(null);\n",
    )
    _write(repo / f2, "export function fallback() { return new Response('ok'); }\n")
    _write(repo / f3, "<script>export function GET() {}</script>\n")

    routes = _extract(repo, [f1, f2, f3])
    got = {(r["method"], r["route_or_trigger"], r["rule_id"]) for r in routes}
    assert got == {
        ("GET", "/users/{id}", "builtin:routes.sveltekit"),
        ("DELETE", "/users/{id}", "builtin:routes.sveltekit"),
        ("ANY", "/docs/*slug", "builtin:routes.sveltekit"),
    }


def test_nuxt_nitro_method_suffix_and_nested_api_routes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "package.json", json.dumps({"dependencies": {"nuxt": "^3.12.0"}}))
    f1 = "server/api/users/[id].delete.ts"
    f2 = "server/api/users/index.get.ts"
    f3 = "server/routes/health.ts"
    f4 = "server/utils/helper.ts"
    _write(repo / f1, "export default defineEventHandler((event) => ({ ok: true }));\n")
    _write(repo / f2, "export default defineEventHandler(() => []);\n")
    _write(repo / f3, "export default eventHandler(() => 'ok');\n")
    _write(repo / f4, "export function helper() { return 1; }\n")

    routes = _extract(repo, [f1, f2, f3, f4])
    got = {(r["method"], r["route_or_trigger"], r["rule_id"]) for r in routes}
    assert got == {
        ("DELETE", "/api/users/{id}", "builtin:routes.nuxt"),
        ("GET", "/api/users", "builtin:routes.nuxt"),
        ("ANY", "/health", "builtin:routes.nuxt"),
    }


def test_remix_loader_and_action_routes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "package.json", json.dumps({"dependencies": {"@remix-run/node": "^2.9.0"}}))
    f1 = "app/routes/$orgId.projects.tsx"
    f2 = "app/routes/_auth.login.tsx"
    f3 = "app/components/Card.tsx"
    _write(
        repo / f1,
        "export async function loader() { return null; }\n"
        "export async function action() { return null; }\n"
        "export default function Projects() { return <div />; }\n",
    )
    _write(repo / f2, "export const action = async () => null;\n")
    _write(repo / f3, "export function loader() { return null; }\n")

    routes = _extract(
        repo,
        [f1, f2, f3],
        symbols=[
            ("app/routes/$orgId.projects.loader", "loader", f1),
            ("app/routes/$orgId.projects.action", "action", f1),
            ("app/routes/_auth.login.action", "action", f2),
        ],
    )
    by_key = {(r["method"], r["route_or_trigger"]): r for r in routes}
    assert set(by_key) == {
        ("GET", "/{orgId}/projects"),
        ("POST", "/{orgId}/projects"),
        ("POST", "/login"),
    }
    assert (
        by_key[("GET", "/{orgId}/projects")]["symbol_fqname"] == "app/routes/$orgId.projects.loader"
    )
    assert (
        by_key[("POST", "/{orgId}/projects")]["symbol_fqname"]
        == "app/routes/$orgId.projects.action"
    )
    assert by_key[("POST", "/login")]["symbol_fqname"] == "app/routes/_auth.login.action"


def test_trpc_router_procedures_and_protected_auth(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "package.json", json.dumps({"dependencies": {"@trpc/server": "^11.0.0"}}))
    f1 = "src/routers/user.ts"
    _write(
        repo / f1,
        "import { router, publicProcedure, protectedProcedure } from '../trpc';\n\n"
        "export const userRouter = router({\n"
        "  list: publicProcedure.query(() => []),\n"
        "  create: protectedProcedure.mutation(({ input }) => input),\n"
        "  admin: router({\n"
        "    purge: protectedProcedure.mutation(() => true),\n"
        "  }),\n"
        "});\n",
    )

    routes = _extract(repo, [f1])
    by_key = {(r["method"], r["route_or_trigger"]): r for r in routes}
    assert set(by_key) == {
        ("GET", "/trpc/list"),
        ("POST", "/trpc/create"),
        ("POST", "/trpc/admin.purge"),
    }
    assert json.loads(by_key[("GET", "/trpc/list")]["auth_symbols_json"]) == []
    assert json.loads(by_key[("POST", "/trpc/create")]["auth_symbols_json"]) == [
        "protectedProcedure"
    ]
    assert json.loads(by_key[("POST", "/trpc/admin.purge")]["auth_symbols_json"]) == [
        "protectedProcedure"
    ]


def test_file_router_ignores_default_export_body_substrings(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "package.json", json.dumps({"dependencies": {"@remix-run/node": "^2.9.0"}}))
    f1 = "app/routes/contact.tsx"
    f2 = "app/routes/settings.tsx"
    _write(
        repo / f1,
        "export default function Contact() {\n"
        "  const loaderData = useLoaderData();\n"
        "  return <form action='/contact' className='loader'>{loaderData}</form>;\n"
        "}\n",
    )
    _write(
        repo / f2,
        "export async function loader() { return null; }\n"
        "export default function Settings() {\n"
        "  return <form action='/settings' className='loader' />;\n"
        "}\n",
    )

    routes = _extract(repo, [f1, f2])
    assert [(r["method"], r["route_or_trigger"]) for r in routes] == [("GET", "/settings")]


def test_sveltekit_double_bracket_optional_params(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "package.json", json.dumps({"dependencies": {"@sveltejs/kit": "^2.0.0"}}))
    f1 = "src/routes/[[lang]]/users/+server.ts"
    f2 = "src/routes/[[lang=locale]]/posts/+server.ts"
    f3 = "src/routes/noop/+server.ts"
    _write(repo / f1, "export function GET() { return new Response('ok'); }\n")
    _write(repo / f2, "export function POST() { return new Response('ok'); }\n")
    _write(repo / f3, "export default function helper() { return 'GET fallback'; }\n")

    routes = _extract(repo, [f1, f2, f3])
    got = {(r["method"], r["route_or_trigger"]) for r in routes}
    assert got == {
        ("GET", "/{lang}/users"),
        ("POST", "/{lang}/posts"),
    }


def test_trpc_auth_excludes_input_handler_and_handles_member_and_use(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "package.json", json.dumps({"dependencies": {"@trpc/server": "^11.0.0"}}))
    f1 = "src/routers/auth.ts"
    _write(
        repo / f1,
        "import { router, publicProcedure, t } from '../trpc';\n\n"
        "export const authRouter = router({\n"
        "  login: publicProcedure.input(authSchema).output(sessionSchema).mutation(handleAuth),\n"
        "  verifyEmail: publicProcedure.input(verifyTokenSchema).mutation(verifyHandler),\n"
        "  profile: t.protectedProcedure.query(getProfile),\n"
        "  secret: publicProcedure.use(requireAuth).input(payloadSchema).mutation(saveSecret),\n"
        "});\n",
    )

    routes = _extract(repo, [f1])
    by_key = {(r["method"], r["route_or_trigger"]): r for r in routes}
    assert set(by_key) == {
        ("POST", "/trpc/login"),
        ("POST", "/trpc/verifyEmail"),
        ("GET", "/trpc/profile"),
        ("POST", "/trpc/secret"),
    }
    assert json.loads(by_key[("POST", "/trpc/login")]["auth_symbols_json"]) == []
    assert json.loads(by_key[("POST", "/trpc/verifyEmail")]["auth_symbols_json"]) == []
    assert json.loads(by_key[("GET", "/trpc/profile")]["auth_symbols_json"]) == [
        "t.protectedProcedure"
    ]
    assert json.loads(by_key[("POST", "/trpc/secret")]["auth_symbols_json"]) == ["requireAuth"]
