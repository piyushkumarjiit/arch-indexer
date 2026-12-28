"""Hono handler probes. P[name] = (files, expected 'METHOD /path' list)."""

from __future__ import annotations

P: dict[str, tuple[dict[str, str], list[str]]] = {}
PK = {"package.json": '{"name":"app","type":"module","dependencies":{"hono":"^4.0.0"}}'}
HO = "import { Hono } from 'hono'\n"
HS = (
    "import { createFactory } from 'hono/factory'\n"
    "const factory = createFactory()\n"
    "export const plain = (c) => c.json(1)\n"
    "export async function fn(c) { return c.json(1) }\n"
    "export const made = factory.createHandlers(async (c) => c.json(1))\n"
    "export const defined = factory.defineHandler(async () => 1)\n"
    "export const ctl = { list: (c) => c.json(1) }\n"
    "export class Ctl { static list(c) { return c.json(1) } }\n"
)


def one(n: str, expr: str, imp: str) -> None:
    P["h-" + n] = (
        {
            **PK,
            "handlers.ts": HS,
            "index.ts": HO
            + (
                f"import {imp} from './handlers'\nconst app = new Hono()\n"
                f"app.get('/x', {expr})\nexport default app\n"
            ),
        },
        ["GET /x"],
    )


one("inline", "(c) => c.json(1)", "{ plain }")
one("inline-wrapped", "defineHandler(async () => 1)", "{ plain }")
one("imported-arrow", "plain", "{ plain }")
one("imported-fn", "fn", "{ fn }")
one("imported-createHandlers", "...made", "{ made }")
one("imported-defineHandler", "defined", "{ defined }")
one("object-member", "ctl.list", "{ ctl }")
one("static-method", "Ctl.list", "{ Ctl }")
one("namespace", "h.fn", "* as h")
P["h-local-fn"] = (
    {
        **PK,
        "index.ts": HO
        + (
            "async function list(c) { return c.json(1) }\nconst app = new Hono()\n"
            "app.get('/x', list)\nexport default app\n"
        ),
    },
    ["GET /x"],
)
