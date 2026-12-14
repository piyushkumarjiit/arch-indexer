# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for repository store propagation and type/import reference evidence (spec §6.1)."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.boundaries import _declares_typed_ident
from arch_indexer.graph import build_graph
from arch_indexer.store import IndexStore


def test_spring_data_repository_propagates_store_and_entity_is_evidence_only(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    files = [
        {
            "path": "src/OrderEntity.java",
            "language": "java",
            "sha256": "a",
            "line_count": 10,
            "module": "com.acme.orders",
            "tier": "scip",
            "ecosystem": "maven",
        },
        {
            "path": "src/OrderRepository.java",
            "language": "java",
            "sha256": "b",
            "line_count": 10,
            "module": "com.acme.orders",
            "tier": "scip",
            "ecosystem": "maven",
        },
        {
            "path": "src/OrderService.java",
            "language": "java",
            "sha256": "c",
            "line_count": 12,
            "module": "com.acme.orders",
            "tier": "scip",
            "ecosystem": "maven",
        },
    ]
    symbols = [
        {
            "fqname": "com.acme.orders.OrderEntity",
            "name": "OrderEntity",
            "kind": "class",
            "file_path": "src/OrderEntity.java",
            "start_line": 3,
            "end_line": 9,
            "body_sha256": "1",
        },
        {
            "fqname": "com.acme.orders.OrderRepository",
            "name": "OrderRepository",
            "kind": "interface",
            "file_path": "src/OrderRepository.java",
            "start_line": 2,
            "end_line": 8,
            "body_sha256": "2",
        },
        {
            "fqname": "com.acme.orders.OrderRepository.findByCustomer",
            "name": "findByCustomer",
            "kind": "method",
            "file_path": "src/OrderRepository.java",
            "start_line": 4,
            "end_line": 4,
            "body_sha256": "3",
        },
        {
            "fqname": "com.acme.orders.OrderService",
            "name": "OrderService",
            "kind": "class",
            "file_path": "src/OrderService.java",
            "start_line": 1,
            "end_line": 12,
            "body_sha256": "4",
        },
        {
            "fqname": "com.acme.orders.OrderService.createOrder",
            "name": "createOrder",
            "kind": "method",
            "file_path": "src/OrderService.java",
            "start_line": 3,
            "end_line": 10,
            "body_sha256": "5",
        },
    ]
    relations = [
        {
            "source_fqname": "com.acme.orders.OrderRepository",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
            "kind": "extends",
            "file_path": "src/OrderRepository.java",
            "line": 2,
            "tier": "scip",
        }
    ]
    references = [
        # Entity annotations are ref_kind='type' -> must add evidence only, no reads edge.
        {
            "symbol_fqname": "jakarta.persistence.Entity",
            "file_path": "src/OrderEntity.java",
            "line": 3,
            "col": 1,
            "ref_kind": "type",
        },
        # Legacy unresolved row with ref_kind=None at same (file_path, line) must also be skipped.
        # Call to inherited CrudRepository#save resolved via repository interface
        {
            "symbol_fqname": "com.acme.orders.OrderRepository.save",
            "file_path": "src/OrderService.java",
            "line": 6,
            "col": 4,
            "ref_kind": "call",
        },
        # Call to declared custom repository query method
        {
            "symbol_fqname": "com.acme.orders.OrderRepository.findByCustomer",
            "file_path": "src/OrderService.java",
            "line": 8,
            "col": 4,
            "ref_kind": "call",
        },
    ]
    unresolved_refs = [
        {
            "file_path": "src/OrderEntity.java",
            "line": 3,
            "raw_symbol": "org.springframework.data.jpa.Entity",
            "language": "java",
            "ref_kind": None,
        },
        {
            "file_path": "src/OrderEntity.java",
            "line": 5,
            "raw_symbol": "jakarta.persistence.Table",
            "language": "java",
            "ref_kind": "type",
        },
        {
            "file_path": "src/OrderRepository.java",
            "line": 1,
            "raw_symbol": "org.springframework.data.jpa.repository.JpaRepository",
            "language": "java",
            "ref_kind": "import",
        },
    ]

    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=references,
            unresolved_refs=unresolved_refs,
            symbol_relations=relations,
        )
        graph = build_graph(store, repo)

    jpa_edges = [e for e in graph["edges"] if e["target"] == "ds:jpa"]
    assert jpa_edges, "Expected edges from service to ds:jpa"
    sources = {e["source"] for e in jpa_edges}
    assert "sym:com.acme.orders.OrderService.createOrder" in sources
    assert "sym:com.acme.orders.OrderEntity" not in sources
    assert any(e["kind"] == "writes" for e in jpa_edges)
    assert any(e["kind"] == "reads" for e in jpa_edges)

    stores = {d["id"]: d for d in graph["data_stores"]}
    assert "ds:jpa" in stores
    assert "src/OrderEntity.java:3" in stores["ds:jpa"]["evidence"]
    assert "src/OrderRepository.java:1" in stores["ds:jpa"]["evidence"]


def test_kotlin_spring_data_service_emits_writes_and_reads_to_inherited_repo(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    pkg = "com.acme.orders"
    kt_dir = repo / "src" / "main" / "kotlin" / "com" / "acme" / "orders"
    kt_dir.mkdir(parents=True)

    (kt_dir / "OrderRepository.kt").write_text(
        f"package {pkg}\n"
        "import org.springframework.data.jpa.repository.JpaRepository\n"
        "interface OrderRepository : JpaRepository<OrderEntity, Long>\n",
        encoding="utf-8",
    )
    svc_source = (
        f"package {pkg}\n"
        "import org.springframework.stereotype.Service\n"
        "@Service\n"
        "class OrderService(\n"
        "    private val orderRepository: OrderRepository,\n"
        ") {\n"
        "    fun createOrder(entity: OrderEntity) {\n"
        "        orderRepository.save(entity)\n"
        "    }\n"
        "    fun loadByParam(repo: OrderRepository, id: Long) {\n"
        "        repo.findById(id)\n"
        "    }\n"
        "}\n"
    )
    (kt_dir / "OrderService.kt").write_text(svc_source, encoding="utf-8")

    repo_rel = "src/main/kotlin/com/acme/orders/OrderRepository.kt"
    svc_rel = "src/main/kotlin/com/acme/orders/OrderService.kt"
    svc_lines = svc_source.splitlines()

    def ref_at(
        fqname: str,
        line_no: int,
        token: str,
        ref_kind: str,
        occurrence: int = 0,
    ) -> dict[str, object]:
        line_text = svc_lines[line_no - 1]
        col = -1
        start = 0
        for _ in range(occurrence + 1):
            col = line_text.index(token, start)
            start = col + len(token)
        return {
            "symbol_fqname": fqname,
            "file_path": svc_rel,
            "line": line_no,
            "col": col,
            "ref_kind": ref_kind,
        }

    files = [
        {
            "path": repo_rel,
            "language": "kotlin",
            "sha256": "repo",
            "line_count": 3,
            "module": pkg,
            "tier": "scip",
            "ecosystem": "maven",
        },
        {
            "path": svc_rel,
            "language": "kotlin",
            "sha256": "svc",
            "line_count": len(svc_lines),
            "module": pkg,
            "tier": "scip",
            "ecosystem": "maven",
        },
    ]
    symbols = [
        {
            "fqname": f"{pkg}.OrderRepository",
            "name": "OrderRepository",
            "kind": "interface",
            "file_path": repo_rel,
            "start_line": 3,
            "end_line": 3,
            "body_sha256": "1",
        },
        {
            "fqname": f"{pkg}.OrderService",
            "name": "OrderService",
            "kind": "class",
            "file_path": svc_rel,
            "start_line": 4,
            "end_line": 13,
            "body_sha256": "2",
        },
        {
            "fqname": f"{pkg}.OrderService.orderRepository",
            "name": "orderRepository",
            "kind": "field",
            "file_path": svc_rel,
            "start_line": 5,
            "end_line": 5,
            "body_sha256": "3",
        },
        {
            "fqname": f"{pkg}.OrderService.createOrder",
            "name": "createOrder",
            "kind": "method",
            "file_path": svc_rel,
            "start_line": 7,
            "end_line": 9,
            "body_sha256": "4",
        },
        {
            "fqname": f"{pkg}.OrderService.loadByParam",
            "name": "loadByParam",
            "kind": "method",
            "file_path": svc_rel,
            "start_line": 10,
            "end_line": 12,
            "body_sha256": "5",
        },
    ]
    relations = [
        {
            "source_fqname": f"{pkg}.OrderRepository",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
            "kind": "extends",
            "file_path": repo_rel,
            "line": 3,
            "tier": "scip",
        }
    ]
    references = [
        ref_at(f"{pkg}.OrderRepository", 5, "OrderRepository", "type"),
        ref_at(f"{pkg}.OrderService.orderRepository", 8, "orderRepository", "read"),
        ref_at("org.springframework.data.repository.CrudRepository.save", 8, "save", "call"),
        ref_at(f"{pkg}.OrderRepository", 10, "OrderRepository", "type"),
        ref_at(
            "org.springframework.data.repository.CrudRepository.findById", 11, "findById", "call"
        ),
    ]

    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=references,
            symbol_relations=relations,
        )
        graph = build_graph(store, repo)

    jpa_edges = [e for e in graph["edges"] if e["target"] == "ds:jpa"]
    writes_sources = {e["source"] for e in jpa_edges if e["kind"] == "writes"}
    reads_sources = {e["source"] for e in jpa_edges if e["kind"] == "reads"}
    assert f"sym:{pkg}.OrderService.createOrder" in writes_sources
    assert f"sym:{pkg}.OrderService.loadByParam" in reads_sources


def test_declares_typed_ident_supports_java_and_kotlin_syntax() -> None:
    positive_cases = [
        ("  private final OrderRepository orderRepository;", "OrderRepository", "orderRepository"),
        ("  OrderRepository<OrderEntity> repo = null;", "OrderRepository", "repo"),
        ("    private val orderRepository: OrderRepository,", "OrderRepository", "orderRepository"),
        ("class Svc(private val repo: OrderRepository) {", "OrderRepository", "repo"),
        ("    val repo: OrderRepository<OrderEntity>? = null", "OrderRepository", "repo"),
        ("    lateinit var repo: OrderRepository // injected", "OrderRepository", "repo"),
        ("    fun save(repo: OrderRepository) {", "OrderRepository", "repo"),
    ]
    for line, type_name, ident in positive_cases:
        col = line.index(type_name)
        assert _declares_typed_ident(line, col, type_name, ident), f"Expected True: {line!r}"

    negative_cases = [
        ("    fun getRepo(): OrderRepository {", "OrderRepository", "getRepo"),
        ("    val otherOrderRepository: OrderRepository", "OrderRepository", "orderRepository"),
        ("    val repo: OrderRepositoryExtra", "OrderRepository", "repo"),
        ("    val repo = other as OrderRepository", "OrderRepository", "repo"),
        ("    val repo: OrderRepository.Factory", "OrderRepository", "repo"),
    ]
    for line, type_name, ident in negative_cases:
        col = line.index(type_name)
        assert not _declares_typed_ident(line, col, type_name, ident), f"Expected False: {line!r}"
