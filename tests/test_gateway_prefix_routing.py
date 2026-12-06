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
