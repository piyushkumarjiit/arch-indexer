"""Behavioral tests for deterministic SymbolRole classification."""

from __future__ import annotations

import json

from arch_indexer.core.symbol_roles import NOISE_SIGNAL_ROLES, SymbolRole, classify_symbol_roles


def _sym(fq: str, kind: str, *, decs: list[str] | None = None, path: str = "") -> dict:
    return {
        "fqname": fq,
        "name": fq.rsplit("#", 1)[-1].rsplit(".", 1)[-1],
        "kind": kind,
        "decorators_json": json.dumps(decs or []),
        "file_path": path,
    }


def _rel(src: str, tgt: str) -> dict:
    return {"source_fqname": src, "target_fqname": tgt, "kind": "extends"}


def test_noise_signal_roles_contract() -> None:
    assert frozenset({SymbolRole.DTO_RECORD, SymbolRole.EXCEPTION}) == NOISE_SIGNAL_ROLES
    assert len(SymbolRole) == 9


def test_java_roles_and_container_inheritance() -> None:
    cases = [
        ("com.acme.OrderController", "class", ["@RestController"], SymbolRole.CONTROLLER),
        ("com.acme.OrderController.create", "method", [], SymbolRole.CONTROLLER),
        ("com.acme.OrderService", "class", ["@Service"], SymbolRole.SERVICE),
        ("com.acme.OrderRepo", "interface", [], SymbolRole.REPOSITORY),
        ("com.acme.OrderEntity", "class", ["@Entity", "@Table"], SymbolRole.ENTITY),
        ("com.acme.OrderRecord", "record", [], SymbolRole.DTO_RECORD),
        ("com.acme.OrderRecord.id", "method", [], SymbolRole.DTO_RECORD),
        ("com.acme.OrderBean", "class", [], SymbolRole.DTO_RECORD),
        ("com.acme.OrderBean.getId", "method", [], SymbolRole.DTO_RECORD),
        ("com.acme.OrderBean.setId", "method", [], SymbolRole.DTO_RECORD),
        ("com.acme.OrderNotFoundException", "class", [], SymbolRole.EXCEPTION),
        ("com.acme.OrderNotFoundException.<init>", "constructor", [], SymbolRole.EXCEPTION),
        ("com.acme.AppConfig", "class", ["@Configuration"], SymbolRole.CONFIG),
        ("com.acme.PayClient", "interface", ['@FeignClient("pay")'], SymbolRole.HTTP_CLIENT),
        ("com.acme.MathUtil", "class", [], SymbolRole.OTHER),
    ]
    symbols = [_sym(fq, k, decs=d) for fq, k, d, _ in cases]
    rels = [
        _rel("com.acme.OrderRepo", "org.springframework.data.JpaRepository"),
        _rel("com.acme.OrderNotFoundException", "java.lang.RuntimeException"),
    ]
    roles = classify_symbol_roles(symbols, rels)
    assert {fq: roles[fq][0] for fq, *_ in cases} == {fq: r for fq, _, _, r in cases}
    assert roles["com.acme.OrderRecord.id"][0] in NOISE_SIGNAL_ROLES
    assert roles["com.acme.OrderNotFoundException.<init>"][0] in NOISE_SIGNAL_ROLES


def test_python_go_ts_roles_and_entrypoints() -> None:
    cases = [
        ("app.models.User", "class", [], "", SymbolRole.ENTITY),
        ("app.schemas.UserPayload", "class", [], "", SymbolRole.DTO_RECORD),
        ("app.schemas.UserPayload.__init__", "method", [], "", SymbolRole.DTO_RECORD),
        ("app.schemas.ItemDC", "class", ["@dataclass(frozen=True)"], "", SymbolRole.DTO_RECORD),
        ("app.errors.BillingError", "class", [], "", SymbolRole.EXCEPTION),
        ("app.services.charge", "function", [], "app/services/billing.py", SymbolRole.SERVICE),
        ("app.clients.BillingHttpClient", "class", [], "", SymbolRole.HTTP_CLIENT),
        ("orders.OrderHandler", "struct", [], "", SymbolRole.OTHER),
        ("orders.(*OrderHandler).GetOrder", "method", [], "", SymbolRole.CONTROLLER),
        ("orders.OrderService", "struct", [], "", SymbolRole.SERVICE),
        ("orders.(*OrderService).Process", "method", [], "", SymbolRole.SERVICE),
        ("web.CreateOrderRequest", "interface", [], "", SymbolRole.DTO_RECORD),
        ("web.OrderDto", "type", [], "", SymbolRole.DTO_RECORD),
    ]
    symbols = [_sym(fq, k, decs=d, path=p) for fq, k, d, p, _ in cases]
    rels = [
        _rel("app.models.User", "sqlalchemy.orm.DeclarativeBase"),
        _rel("app.schemas.UserPayload", "pydantic.BaseModel"),
        _rel("app.errors.BillingError", "Exception"),
    ]
    entrypoints = [{"kind": "http", "symbol_fqname": "orders.(*OrderHandler).GetOrder"}]
    roles = classify_symbol_roles(symbols, rels, entrypoints=entrypoints)
    assert {fq: roles[fq][0] for fq, *_ in cases} == {fq: r for fq, _, _, _, r in cases}
    assert classify_symbol_roles(symbols, rels, entrypoints=entrypoints) == roles


def test_accessor_heuristic_does_not_override_naming_or_service_layer() -> None:
    cases = [
        ("app.UserService", "class", "", SymbolRole.SERVICE),
        ("app.UserService.__init__", "method", "", SymbolRole.SERVICE),
        ("app.UserService.get_user", "method", "", SymbolRole.SERVICE),
        ("app.PayHttpClient", "class", "", SymbolRole.HTTP_CLIENT),
        ("app.PayHttpClient.get_payment", "method", "", SymbolRole.HTTP_CLIENT),
        ("com.a.UserService", "interface", "", SymbolRole.SERVICE),
        ("com.a.UserService.getUser", "method", "", SymbolRole.SERVICE),
        ("app.services.Thing", "class", "app/services/thing.py", SymbolRole.SERVICE),
        ("app.services.Thing.get", "method", "app/services/thing.py", SymbolRole.SERVICE),
    ]
    symbols = [_sym(fq, kind, path=path) for fq, kind, path, _ in cases]
    roles = classify_symbol_roles(symbols, [])
    assert {fq: roles[fq][0] for fq, *_ in cases} == {fq: role for fq, _, _, role in cases}


def test_accessor_heuristic_applies_only_to_class_members() -> None:
    cases = [
        ("com.a.OrderBean", "class", SymbolRole.DTO_RECORD),
        ("com.a.OrderBean.OrderBean", "method", SymbolRole.DTO_RECORD),
        ("com.a.OrderBean.getId", "method", SymbolRole.DTO_RECORD),
        ("com.a.OrderBean.setId", "method", SymbolRole.DTO_RECORD),
        ("app.Ledger", "class", SymbolRole.OTHER),
        ("app.Ledger.get_balance", "method", SymbolRole.OTHER),
        ("com.a.Reader", "interface", SymbolRole.OTHER),
        ("com.a.Reader.getValue", "method", SymbolRole.OTHER),
    ]
    symbols = [_sym(fq, kind) for fq, kind, _ in cases]
    roles = classify_symbol_roles(symbols, [])
    assert {fq: roles[fq][0] for fq, *_ in cases} == {fq: role for fq, _, role in cases}


def test_accessor_heuristic_requires_a_property_accessor() -> None:
    cases = [
        ("app.cache.RedisCache", "class", SymbolRole.OTHER),
        ("app.cache.RedisCache.__init__", "method", SymbolRole.OTHER),
        ("app.cache.RedisCache.get", "method", SymbolRole.OTHER),
        ("app.cache.RedisCache.set", "method", SymbolRole.OTHER),
        ("com.a.LocalCache", "class", SymbolRole.OTHER),
        ("com.a.LocalCache.get", "method", SymbolRole.OTHER),
        ("com.a.LocalCache.set", "method", SymbolRole.OTHER),
        ("app.Thing", "class", SymbolRole.OTHER),
        ("app.Thing.__init__", "method", SymbolRole.OTHER),
    ]
    symbols = [_sym(fq, kind) for fq, kind, _ in cases]
    roles = classify_symbol_roles(symbols, [])
    assert {fq: roles[fq][0] for fq, *_ in cases} == {fq: role for fq, _, role in cases}


def test_typescript_constructor_counts_as_boilerplate() -> None:
    cases = [
        ("src.order.Order", "class", SymbolRole.DTO_RECORD),
        ("src.order.Order.constructor", "method", SymbolRole.DTO_RECORD),
        ("src.order.Order.getId", "method", SymbolRole.DTO_RECORD),
        ("src.order.Order.setId", "method", SymbolRole.DTO_RECORD),
    ]
    symbols = [_sym(fq, kind) for fq, kind, _ in cases]
    roles = classify_symbol_roles(symbols, [])
    assert {fq: roles[fq][0] for fq, *_ in cases} == {fq: role for fq, _, role in cases}


def test_service_layer_detection_is_path_depth_independent() -> None:
    cases = [
        ("services.billing.charge", "function", "services/billing.py", SymbolRole.SERVICE),
        ("services.billing.Ledger", "class", "services/billing.py", SymbolRole.SERVICE),
        ("service.core.run", "function", "service/core.py", SymbolRole.SERVICE),
        ("services\\billing.reconcile", "function", "services\\billing.py", SymbolRole.SERVICE),
        ("app.services.util.reconcile", "function", "app/services/util.py", SymbolRole.SERVICE),
        ("app.domain.charge", "function", "app/domain/charge.py", SymbolRole.OTHER),
    ]
    symbols = [_sym(fq, kind, path=path) for fq, kind, path, _ in cases]
    roles = classify_symbol_roles(symbols, [])
    assert {fq: roles[fq][0] for fq, *_ in cases} == {fq: role for fq, _, _, role in cases}
    assert roles["services.billing.charge"][1] == "service layer"
    assert roles["app.services.util.reconcile"][1] == roles["services.billing.charge"][1]


def test_record_suffix_interfaces_and_types_classify_as_dto_record() -> None:
    cases = [
        ("com.acme.AuditRecord", "interface", SymbolRole.DTO_RECORD),
        ("com.acme.AuditRecord.requestId", "method", SymbolRole.DTO_RECORD),
        ("web.LoggingConfigRecord", "type", SymbolRole.DTO_RECORD),
    ]
    symbols = [_sym(fq, kind) for fq, kind, _ in cases]
    roles = classify_symbol_roles(symbols, [])
    assert {fq: roles[fq][0] for fq, *_ in cases} == {fq: role for fq, _, role in cases}


def test_nested_builders_in_dto_or_entity_classify_as_dto_record() -> None:
    cases = [
        ("com.acme.ApiCallEvent", "class", ["@Data"], SymbolRole.DTO_RECORD),
        ("com.acme.ApiCallEvent.Builder", "class", [], SymbolRole.DTO_RECORD),
        ("com.acme.ApiCallEvent.Builder.customerId", "method", [], SymbolRole.DTO_RECORD),
        ("com.acme.CartItem", "class", ["@Entity"], SymbolRole.ENTITY),
        ("com.acme.CartItem.CartItemBuilder", "class", [], SymbolRole.DTO_RECORD),
        ("com.acme.CartItem.CartItemBuilder.quantity", "method", [], SymbolRole.DTO_RECORD),
    ]
    symbols = [_sym(fq, kind, decs=decs) for fq, kind, decs, _ in cases]
    roles = classify_symbol_roles(symbols, [])
    assert {fq: roles[fq][0] for fq, *_ in cases} == {fq: role for fq, _, _, role in cases}
    assert (
        roles["com.acme.ApiCallEvent.Builder"][1]
        == "builder for dto_record container com.acme.ApiCallEvent"
    )
    assert (
        roles["com.acme.CartItem.CartItemBuilder"][1]
        == "builder for entity container com.acme.CartItem"
    )


def test_top_level_and_non_data_nested_builders_stay_other() -> None:
    cases = [
        ("com.acme.FooBuilder", "class", [], SymbolRole.OTHER),
        ("com.acme.FooBuilder.compile", "method", [], SymbolRole.OTHER),
        ("com.acme.DqlPlanBuilder", "interface", [], SymbolRole.OTHER),
        ("com.acme.DqlPlanBuilder.build", "method", [], SymbolRole.OTHER),
        ("com.acme.OrderService", "class", ["@Service"], SymbolRole.SERVICE),
        ("com.acme.OrderService.Builder", "class", [], SymbolRole.OTHER),
        ("com.acme.OrderService.Builder.configure", "method", [], SymbolRole.OTHER),
    ]
    symbols = [_sym(fq, kind, decs=decs) for fq, kind, decs, _ in cases]
    roles = classify_symbol_roles(symbols, [])
    assert {fq: roles[fq][0] for fq, *_ in cases} == {fq: role for fq, _, _, role in cases}


def test_behavioral_interface_stays_other() -> None:
    cases = [
        ("com.acme.ActionExecutionContext", "interface", SymbolRole.OTHER),
        ("com.acme.ActionExecutionContext.actionId", "method", SymbolRole.OTHER),
        ("com.acme.ActionExecutionContext.progress", "method", SymbolRole.OTHER),
        ("com.acme.ActionExecutionContext.waitForConfirmation", "method", SymbolRole.OTHER),
    ]
    symbols = [_sym(fq, kind) for fq, kind, _ in cases]
    roles = classify_symbol_roles(symbols, [])
    assert {fq: roles[fq][0] for fq, *_ in cases} == {fq: role for fq, _, role in cases}


def test_nested_builders_in_service_layer_dto_or_entity_classify_as_dto_record() -> None:
    cases = [
        ("com.acme.services.ApiCallEvent", "class", ["@Data"], "", SymbolRole.DTO_RECORD),
        ("com.acme.services.ApiCallEvent.Builder", "class", [], "", SymbolRole.DTO_RECORD),
        (
            "com.acme.services.ApiCallEvent.Builder.customerId",
            "method",
            [],
            "",
            SymbolRole.DTO_RECORD,
        ),
        (
            "com.acme.CartItem",
            "class",
            ["@Entity"],
            "src/service/CartItem.java",
            SymbolRole.ENTITY,
        ),
        (
            "com.acme.CartItem.CartItemBuilder",
            "class",
            [],
            "src/service/CartItem.java",
            SymbolRole.DTO_RECORD,
        ),
        (
            "com.acme.CartItem.CartItemBuilder.quantity",
            "method",
            [],
            "src/service/CartItem.java",
            SymbolRole.DTO_RECORD,
        ),
        ("com.acme.services.Tagged", "class", ["@Data"], "", SymbolRole.DTO_RECORD),
        ("com.acme.services.Tagged.Builder", "class", ["@Service"], "", SymbolRole.SERVICE),
    ]
    symbols = [_sym(fq, kind, decs=decs, path=path) for fq, kind, decs, path, _ in cases]
    roles = classify_symbol_roles(symbols, [])
    assert {fq: roles[fq][0] for fq, *_ in cases} == {fq: role for fq, _, _, _, role in cases}
