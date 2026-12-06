from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.route_link import link_calls
from arch_indexer.core.toolchain import is_gateway_config_file, is_infra_file
from arch_indexer.plugins.infra_scanner import InfraScanner


def _scan_gateway_rows(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    scanner = InfraScanner()
    units = scanner.detect(tmp_path)
    assert units, "Expected InfraScanner to detect config files"
    res = scanner.index_unit_tier2(units[0])
    return [
        json.loads(art["summary_json"])
        for art in res.infra_artifacts
        if art["kind"] == "gateway_route"
    ]


def test_bff_strip_prefix_and_spring_context_path(tmp_path: Path) -> None:
    gw = _scan_gateway_rows(
        tmp_path,
        {
            "bff/src/main/resources/application.yaml": (
                "spring:\n"
                "  cloud:\n"
                "    gateway:\n"
                "      routes:\n"
                "        - id: cart-route\n"
                "          uri: lb://cart-service\n"
                "          predicates:\n"
                "            - Path=/api/**\n"
                "          filters:\n"
                "            - StripPrefix=1\n"
            ),
            "cart/src/main/resources/application.properties": (
                "server.servlet.context-path=/cart\n"
            ),
        },
    )
    calls = [
        {
            "path": "/api/cart/storefront/cart/items",
            "method": "POST",
            "file": "fe/cart.ts",
            "line": 12,
        }
    ]
    entries = [
        {
            "id": "ep:POST:/storefront/cart/items",
            "method": "POST",
            "path": "/storefront/cart/items",
            "file": "cart/src/main/java/CartController.java",
            "line": 30,
        }
    ]
    edges = link_calls(calls, entries, gateway_routes=gw)
    assert len(edges) == 1
    assert edges[0]["target"] == "ep:POST:/storefront/cart/items"
    assert edges[0]["confidence"] == "gateway"


def test_spring_gateway_rewrite_path_with_context_path(tmp_path: Path) -> None:
    gw = _scan_gateway_rows(
        tmp_path,
        {
            "gateway/src/main/resources/application.yml": (
                "spring:\n"
                "  cloud:\n"
                "    gateway:\n"
                "      routes:\n"
                "        - id: order-route\n"
                "          uri: http://order:8080\n"
                "          predicates:\n"
                "            - Path=/api/order/**\n"
                "          filters:\n"
                "            - RewritePath=/api/(?<segment>.*), /${segment}\n"
            ),
            "order/src/main/resources/application.properties": (
                "server.servlet.context-path=/order\n"
            ),
        },
    )
    calls = [{"path": "/api/order/items", "method": "GET", "file": "fe/orders.ts", "line": 8}]
    entries = [
        {
            "id": "ep:GET:/items",
            "method": "GET",
            "path": "/items",
            "file": "order/src/main/java/OrderController.java",
            "line": 22,
        }
    ]
    edges = link_calls(calls, entries, gateway_routes=gw)
    assert len(edges) == 1
    assert edges[0]["target"] == "ep:GET:/items"
    assert edges[0]["confidence"] == "gateway"


def test_spring_gateway_strip_prefix_2_without_context_path(tmp_path: Path) -> None:
    gw = _scan_gateway_rows(
        tmp_path,
        {
            "gateway/src/main/resources/application.yml": (
                "spring:\n"
                "  cloud:\n"
                "    gateway:\n"
                "      routes:\n"
                "        - id: orders\n"
                "          uri: lb://order-service\n"
                "          predicates:\n"
                "            - Path=/api/orders/**\n"
                "          filters:\n"
                "            - StripPrefix=2\n"
            ),
        },
    )
    calls = [{"path": "/api/orders/items", "method": "POST", "file": "fe/orders.ts", "line": 15}]
    entries = [
        {
            "id": "ep:POST:/items",
            "method": "POST",
            "path": "/items",
            "file": "order-service/src/main/java/OrderController.java",
            "line": 40,
        }
    ]
    edges = link_calls(calls, entries, gateway_routes=gw)
    assert len(edges) == 1
    assert edges[0]["target"] == "ep:POST:/items"
    assert edges[0]["confidence"] == "gateway"


def test_nginx_template_detected_and_linked(tmp_path: Path) -> None:
    rel = "nginx/templates/default.conf.template"
    conf = (
        "server {\n"
        "    listen 80;\n"
        "    location /billing/ {\n"
        "        proxy_pass http://billing:8080/;\n"
        "    }\n"
        "}\n"
    )
    gw = _scan_gateway_rows(tmp_path, {rel: conf})
    assert is_gateway_config_file(rel, tmp_path / rel)
    assert is_infra_file(rel, full_path=tmp_path / rel)
    assert any(r["source_kind"] == "nginx" and r["prefix"] == "/billing" for r in gw)

    calls = [{"path": "/billing/invoices", "method": "GET", "file": "fe/billing.ts", "line": 5}]
    entries = [
        {
            "id": "ep:GET:/invoices",
            "method": "GET",
            "path": "/invoices",
            "file": "billing/src/main/java/BillingController.java",
            "line": 18,
        }
    ]
    edges = link_calls(calls, entries, gateway_routes=gw)
    assert len(edges) == 1
    assert edges[0]["target"] == "ep:GET:/invoices"
    assert edges[0]["confidence"] == "gateway"


def test_negative_control_unrelated_prefix_does_not_match(tmp_path: Path) -> None:
    gw = _scan_gateway_rows(
        tmp_path,
        {
            "bff/src/main/resources/application.yaml": (
                "spring:\n"
                "  cloud:\n"
                "    gateway:\n"
                "      routes:\n"
                "        - id: orders\n"
                "          uri: lb://order-service\n"
                "          predicates:\n"
                "            - Path=/api/orders/**\n"
                "          filters:\n"
                "            - StripPrefix=2\n"
                "        - id: fallback\n"
                "          uri: lb://cart\n"
                "          predicates:\n"
                "            - Path=/api/**\n"
                "          filters:\n"
                "            - StripPrefix=1\n"
            ),
            "cart/src/main/resources/application.properties": (
                "server.servlet.context-path=/cart\n"
            ),
        },
    )
    calls = [{"path": "/api/other/items", "method": "POST", "file": "fe/other.ts", "line": 9}]
    entries = [
        {
            "id": "ep:POST:/storefront/cart/items",
            "method": "POST",
            "path": "/storefront/cart/items",
            "file": "cart/src/main/java/CartController.java",
            "line": 30,
        },
        {
            "id": "ep:POST:/items",
            "method": "POST",
            "path": "/items",
            "file": "order-service/src/main/java/OrderController.java",
            "line": 40,
        },
    ]
    edges = link_calls(calls, entries, gateway_routes=gw)
    assert edges == []


def test_root_spring_context_path_preserved_and_specific_wins(tmp_path: Path) -> None:
    gw = _scan_gateway_rows(
        tmp_path,
        {
            "src/main/resources/application.properties": "server.servlet.context-path=/root-api\n",
            "billing/src/main/resources/application.yml": (
                "server:\n  servlet:\n    context-path: /billing\n"
            ),
        },
    )
    calls = [
        {"path": "/root-api/users", "method": "GET", "file": "fe/app.ts", "line": 10},
        {"path": "/billing/invoices", "method": "GET", "file": "fe/app.ts", "line": 11},
    ]
    entries = [
        {
            "id": "ep:GET:/users",
            "method": "GET",
            "path": "/users",
            "file": "src/main/java/UserController.java",
            "line": 20,
        },
        {
            "id": "ep:GET:/invoices",
            "method": "GET",
            "path": "/invoices",
            "file": "billing/src/main/java/BillingController.java",
            "line": 30,
        },
    ]
    edges = link_calls(calls, entries, gateway_routes=gw)
    assert {(e["target"], e["metadata"]["line"]) for e in edges} == {
        ("ep:GET:/users", 10),
        ("ep:GET:/invoices", 11),
    }


def test_spring_rewritepath_escaped_placeholder(tmp_path: Path) -> None:
    gw = _scan_gateway_rows(
        tmp_path,
        {
            "gateway/src/main/resources/application.yml": (
                "spring:\n"
                "  cloud:\n"
                "    gateway:\n"
                "      routes:\n"
                "        - id: order-route\n"
                "          uri: http://order:8080\n"
                "          predicates:\n"
                "            - Path=/api/**\n"
                "          filters:\n"
                "            - RewritePath=/api/(?<segment>.*), /$\\{segment}\n"
            ),
        },
    )
    calls = [{"path": "/api/items", "method": "GET", "file": "fe/orders.ts", "line": 4}]
    entries = [
        {
            "id": "ep:GET:/items",
            "method": "GET",
            "path": "/items",
            "file": "order/src/main/java/OrderController.java",
            "line": 12,
        }
    ]
    edges = link_calls(calls, entries, gateway_routes=gw)
    assert len(edges) == 1
    assert edges[0]["target"] == "ep:GET:/items"
    assert edges[0]["confidence"] == "gateway"


def test_gateway_pass_prefers_get_for_methodless_call(tmp_path: Path) -> None:
    gw = _scan_gateway_rows(
        tmp_path,
        {
            "gateway/src/main/resources/application.yml": (
                "spring:\n"
                "  cloud:\n"
                "    gateway:\n"
                "      routes:\n"
                "        - id: order-route\n"
                "          uri: lb://order-service\n"
                "          predicates:\n"
                "            - Path=/api/**\n"
                "          filters:\n"
                "            - StripPrefix=1\n"
            ),
        },
    )
    calls = [{"path": "/api/items", "method": None, "file": "fe/orders.ts", "line": 7}]
    entries = [
        {
            "id": "ep:GET:/items",
            "method": "GET",
            "path": "/items",
            "file": "order-service/src/main/java/OrderController.java",
            "line": 10,
        },
        {
            "id": "ep:POST:/items",
            "method": "POST",
            "path": "/items",
            "file": "order-service/src/main/java/OrderController.java",
            "line": 20,
        },
    ]
    edges = link_calls(calls, entries, gateway_routes=gw)
    assert len(edges) == 1
    assert edges[0]["target"] == "ep:GET:/items"
    assert edges[0]["confidence"] == "gateway"


def test_vite_proxy_brace_balanced_and_ignores_trailing_config(tmp_path: Path) -> None:
    vite_cfg = (
        "import { defineConfig } from 'vite';\n"
        "export default defineConfig({\n"
        "  server: {\n"
        "    proxy: {\n"
        "      '/api': {\n"
        "        rewrite: (path) => {\n"
        "          return path.replace(/^\\/api/, '');\n"
        "        },\n"
        "        headers: { 'x-proxy': '1' },\n"
        "        target: 'http://orders:8080',\n"
        "      },\n"
        "    },\n"
        "  },\n"
        "  define: {\n"
        "    'http://bogus.example.com': 'http://should-not-emit.example.com',\n"
        "  },\n"
        "});\n"
    )
    gw = _scan_gateway_rows(tmp_path, {"vite.config.ts": vite_cfg})
    assert len(gw) == 1
    assert gw[0]["source_kind"] == "vite"
    assert gw[0]["prefix"] == "/api"
    assert gw[0]["strip_prefix"] == 1
    assert gw[0]["target_service"] == "orders"


def test_gateway_pass_does_not_overwrite_parameterized_direct_match(tmp_path: Path) -> None:
    gw = _scan_gateway_rows(
        tmp_path,
        {
            "gateway/src/main/resources/application.yml": (
                "spring:\n"
                "  cloud:\n"
                "    gateway:\n"
                "      routes:\n"
                "        - id: catchall\n"
                "          uri: lb://other-service\n"
                "          predicates:\n"
                "            - Path=/api/**\n"
                "          filters:\n"
                "            - StripPrefix=1\n"
            ),
        },
    )
    calls = [{"path": "/api/users/${id}", "method": "GET", "file": "fe/users.ts", "line": 14}]
    entries = [
        {
            "id": "ep:GET:/api/users/{id}",
            "method": "GET",
            "path": "/api/users/{id}",
            "file": "users/src/main/java/UserController.java",
            "line": 25,
        },
        {
            "id": "ep:GET:/users/{id}",
            "method": "GET",
            "path": "/users/{id}",
            "file": "other-service/src/main/java/OtherController.java",
            "line": 35,
        },
    ]
    edges = link_calls(calls, entries, gateway_routes=gw)
    assert len(edges) == 1
    assert edges[0]["target"] == "ep:GET:/api/users/{id}"
    assert edges[0]["confidence"] == "heuristic"


def test_production_callers_wire_gateway_routes(tmp_path: Path) -> None:
    from arch_indexer.callgraph import build_call_graph
    from arch_indexer.graph import build_graph
    from arch_indexer.reach import query_reach
    from arch_indexer.store import IndexStore

    repo = tmp_path / "repo"
    repo.mkdir()
    gw_rows = _scan_gateway_rows(
        repo,
        {
            "bff/src/main/resources/application.yaml": (
                "spring:\n"
                "  cloud:\n"
                "    gateway:\n"
                "      routes:\n"
                "        - id: cart\n"
                "          uri: lb://cart-service\n"
                "          predicates:\n"
                "            - Path=/api/**\n"
                "          filters:\n"
                "            - StripPrefix=1\n"
            ),
        },
    )
    with IndexStore(tmp_path / "idx.db") as store:
        store.insert_files(
            [
                {
                    "path": "fe/cart.ts",
                    "language": "typescript",
                    "sha256": "h1",
                    "line_count": 10,
                    "module": "fe",
                    "tier": 1,
                    "unit_id": "fe",
                },
                {
                    "path": "cart-service/CartController.java",
                    "language": "java",
                    "sha256": "h2",
                    "line_count": 10,
                    "module": "cart-service",
                    "tier": 1,
                    "unit_id": "be",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "fe.loadCart",
                    "name": "loadCart",
                    "kind": "function",
                    "file_path": "fe/cart.ts",
                    "start_line": 1,
                    "end_line": 10,
                    "body_sha256": "s1",
                },
                {
                    "fqname": "com.acme.CartController.getCart",
                    "name": "getCart",
                    "kind": "method",
                    "file_path": "cart-service/CartController.java",
                    "start_line": 1,
                    "end_line": 10,
                    "body_sha256": "s2",
                },
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "api_call",
                    "name": "fetch",
                    "file_path": "fe/cart.ts",
                    "line": 5,
                    "method": "GET",
                    "route_or_trigger": "/api/cart",
                    "symbol_fqname": "fe.loadCart",
                },
                {
                    "kind": "http",
                    "name": "GET /cart",
                    "file_path": "cart-service/CartController.java",
                    "line": 3,
                    "method": "GET",
                    "route_or_trigger": "/cart",
                    "symbol_fqname": "com.acme.CartController.getCart",
                },
            ]
        )
        store.insert_infra_artifacts(
            [
                {
                    "kind": "gateway_route",
                    "file_path": "bff/src/main/resources/application.yaml",
                    "line": 1,
                    "summary_json": json.dumps(gw_rows[0]),
                }
            ]
        )
        store.conn.commit()

        graph = build_graph(store, repo)
        http_edges = [e for e in graph["edges"] if e["kind"] == "http_request"]
        assert len(http_edges) == 1
        assert http_edges[0]["confidence"] == "gateway"

        cg = build_call_graph(store.conn)
        assert any(
            e.callee == "com.acme.CartController.getCart" and e.kind == "http_request"
            for e in cg.forward.get("fe.loadCart", ())
        )

        reach_res = query_reach(store.conn, "com.acme.CartController.getCart")
        assert any(
            chain["entrypoint"]["symbol_fqname"] == "fe.loadCart" and len(chain["edges"]) == 1
            for chain in reach_res["chains"]
        )


def test_nextjs_rewrite_preserves_destination_prefix(tmp_path: Path) -> None:
    next_cfg = (
        "module.exports = {\n"
        "  async rewrites() {\n"
        "    return [\n"
        "      { source: '/api/:path*', destination: 'http://orders:8080/v1/:path*' },\n"
        "      { source: '/billing/:slug*', destination: 'http://billing:8080/:slug*' },\n"
        "    ];\n"
        "  },\n"
        "};\n"
    )
    gw = _scan_gateway_rows(tmp_path, {"next.config.js": next_cfg})
    calls = [
        {"path": "/api/items", "method": "GET", "file": "fe/orders.ts", "line": 3},
        {"path": "/billing/invoices", "method": "GET", "file": "fe/billing.ts", "line": 4},
    ]
    entries = [
        {
            "id": "ep:GET:/v1/items",
            "method": "GET",
            "path": "/v1/items",
            "file": "orders/src/main/java/OrderController.java",
            "line": 10,
        },
        {
            "id": "ep:GET:/invoices",
            "method": "GET",
            "path": "/invoices",
            "file": "billing/src/main/java/BillingController.java",
            "line": 20,
        },
    ]
    edges = link_calls(calls, entries, gateway_routes=gw)
    assert {(e["target"], e["metadata"]["line"]) for e in edges} == {
        ("ep:GET:/v1/items", 3),
        ("ep:GET:/invoices", 4),
    }


def test_callgraph_and_reach_scope_gateway_routes_by_include_tests(tmp_path: Path) -> None:
    from arch_indexer.callgraph import build_call_graph
    from arch_indexer.reach import query_reach
    from arch_indexer.store import IndexStore

    gw_summary = {
        "type": "gateway_route",
        "source_kind": "nginx",
        "prefix": "/api",
        "strip_prefix": 1,
        "rewrite_regex": None,
        "replacement": None,
        "target_service": "cart-service",
        "service_root": None,
    }
    with IndexStore(tmp_path / "idx.db") as store:
        store.insert_files(
            [
                {
                    "path": "fe/cart.ts",
                    "language": "typescript",
                    "sha256": "h1",
                    "line_count": 10,
                    "module": "fe",
                    "tier": 1,
                    "unit_id": "fe",
                },
                {
                    "path": "cart-service/CartController.java",
                    "language": "java",
                    "sha256": "h2",
                    "line_count": 10,
                    "module": "cart-service",
                    "tier": 1,
                    "unit_id": "be",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "fe.loadCart",
                    "name": "loadCart",
                    "kind": "function",
                    "file_path": "fe/cart.ts",
                    "start_line": 1,
                    "end_line": 10,
                    "body_sha256": "s1",
                },
                {
                    "fqname": "com.acme.CartController.getCart",
                    "name": "getCart",
                    "kind": "method",
                    "file_path": "cart-service/CartController.java",
                    "start_line": 1,
                    "end_line": 10,
                    "body_sha256": "s2",
                },
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "api_call",
                    "name": "fetch",
                    "file_path": "fe/cart.ts",
                    "line": 5,
                    "method": "GET",
                    "route_or_trigger": "/api/cart",
                    "symbol_fqname": "fe.loadCart",
                },
                {
                    "kind": "http",
                    "name": "GET /cart",
                    "file_path": "cart-service/CartController.java",
                    "line": 3,
                    "method": "GET",
                    "route_or_trigger": "/cart",
                    "symbol_fqname": "com.acme.CartController.getCart",
                },
            ]
        )
        store.insert_infra_artifacts(
            [
                {
                    "kind": "gateway_route",
                    "file_path": "tests/fixtures/nginx.conf",
                    "line": 2,
                    "summary_json": json.dumps(gw_summary),
                }
            ]
        )
        store.conn.commit()

        cg_no_tests = build_call_graph(store.conn, include_tests=False)
        assert "fe.loadCart" not in cg_no_tests.forward

        reach_no_tests = query_reach(
            store.conn, "com.acme.CartController.getCart", include_tests=False
        )
        assert not any(
            chain["entrypoint"]["symbol_fqname"] == "fe.loadCart"
            for chain in reach_no_tests["chains"]
        )

        cg_with_tests = build_call_graph(store.conn, include_tests=True)
        assert any(
            e.callee == "com.acme.CartController.getCart" and e.kind == "http_request"
            for e in cg_with_tests.forward.get("fe.loadCart", ())
        )

        reach_with_tests = query_reach(
            store.conn, "com.acme.CartController.getCart", include_tests=True
        )
        assert any(
            chain["entrypoint"]["symbol_fqname"] == "fe.loadCart"
            for chain in reach_with_tests["chains"]
        )


def test_gateway_replacement_applied_when_strip_zero_or_exact_prefix(tmp_path: Path) -> None:
    gw = _scan_gateway_rows(
        tmp_path,
        {
            "nginx/default.conf": (
                "server {\n    location / {\n        proxy_pass http://orders:8080/v1/;\n    }\n}\n"
            ),
            "next.config.js": (
                "module.exports = {\n"
                "  async rewrites() {\n"
                "    return [\n"
                "      { source: '/api/:path*', destination: 'http://billing:8080/v2/:path*' },\n"
                "    ];\n"
                "  },\n"
                "};\n"
            ),
        },
    )
    calls = [
        {"path": "/items", "method": "GET", "file": "fe/orders.ts", "line": 3},
        {"path": "/api", "method": "GET", "file": "fe/billing.ts", "line": 4},
    ]
    entries = [
        {
            "id": "ep:GET:/v1/items",
            "method": "GET",
            "path": "/v1/items",
            "file": "orders/src/main/java/OrderController.java",
            "line": 10,
        },
        {
            "id": "ep:GET:/v2",
            "method": "GET",
            "path": "/v2",
            "file": "billing/src/main/java/BillingController.java",
            "line": 20,
        },
    ]
    edges = link_calls(calls, entries, gateway_routes=gw)
    assert {(e["target"], e["metadata"]["line"]) for e in edges} == {
        ("ep:GET:/v1/items", 3),
        ("ep:GET:/v2", 4),
    }


def test_regex_gateway_prefixes_allow_rewrite_and_proxy_matching(tmp_path: Path) -> None:
    gw = _scan_gateway_rows(
        tmp_path,
        {
            "nginx/default.conf": (
                "server {\n"
                "    location ~ ^/api/(.*)$ {\n"
                "        rewrite ^/api/(.*)$ /$1 break;\n"
                "        proxy_pass http://orders:8080;\n"
                "    }\n"
                "    location ~* ^/v[0-9]+/billing/(.*)$ {\n"
                "        rewrite ^/v[0-9]+/billing/(.*)$ /invoices/$1 break;\n"
                "        proxy_pass http://billing:8080;\n"
                "    }\n"
                "}\n"
            ),
            "gateway/src/main/resources/application.yml": (
                "spring:\n"
                "  cloud:\n"
                "    gateway:\n"
                "      routes:\n"
                "        - id: catalog\n"
                "          uri: http://catalog:8080\n"
                "          filters:\n"
                "            - RewritePath=^/catalog/(?<segment>.*), /$\\{segment}\n"
            ),
            "frontend/vite.config.ts": (
                "export default {\n"
                "  server: {\n"
                "    proxy: {\n"
                "      '^/fallback/.*': {\n"
                "        target: 'http://legacy:8080',\n"
                "        rewrite: (path) => path.replace(/^\\/fallback/, ''),\n"
                "      },\n"
                "    },\n"
                "  },\n"
                "};\n"
            ),
        },
    )
    calls = [
        {"path": "/api/items", "method": "GET", "file": "fe/orders.ts", "line": 10},
        {"path": "/v2/billing/42", "method": "GET", "file": "fe/billing.ts", "line": 11},
        {"path": "/catalog/books", "method": "GET", "file": "fe/catalog.ts", "line": 12},
        {"path": "/fallback/health", "method": "GET", "file": "fe/legacy.ts", "line": 13},
    ]
    entries = [
        {
            "id": "ep:GET:/items",
            "method": "GET",
            "path": "/items",
            "file": "orders/src/main/java/OrderController.java",
            "line": 5,
        },
        {
            "id": "ep:GET:/invoices/{id}",
            "method": "GET",
            "path": "/invoices/{id}",
            "file": "billing/src/main/java/BillingController.java",
            "line": 6,
        },
        {
            "id": "ep:GET:/books",
            "method": "GET",
            "path": "/books",
            "file": "catalog/src/main/java/CatalogController.java",
            "line": 7,
        },
        {
            "id": "ep:GET:/health",
            "method": "GET",
            "path": "/health",
            "file": "legacy/src/main/java/LegacyController.java",
            "line": 8,
        },
    ]
    edges = link_calls(calls, entries, gateway_routes=gw)
    assert {(e["target"], e["metadata"]["line"]) for e in edges} == {
        ("ep:GET:/items", 10),
        ("ep:GET:/invoices/{id}", 11),
        ("ep:GET:/books", 12),
        ("ep:GET:/health", 13),
    }
