"""Java annotation references and non-call boundary refs never become boundary edges.

Cases are reduced from ACP: Spring Data `@Query`/`@Param` on
`AuditRepository.aggregateApiCallsTotal`, JPA `@Column` entity fields, and
Hibernate Validator constraints (`org.hibernate.validator.constraints.URL`).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer import scip_pb2
from arch_indexer.graph import build_graph
from arch_indexer.graph_rules import classify_token_rule
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.java_plugin import JavaPlugin
from arch_indexer.rule_engine import _parse_boundary_rule
from arch_indexer.scip import ingest_scip
from arch_indexer.store import IndexStore

_SPRING_DATA = (
    "semanticdb maven maven/org.springframework.data/spring-data-commons 3.2.0 "
    "org/springframework/data/"
)
_HIBERNATE = "semanticdb maven maven/org.hibernate/hibernate-core 6.4.0 org/hibernate/"
_REPO_REL = "src/main/java/com/acme/AuditRepository.java"


def _audit_repository_unit(tmp_path: Path) -> IndexUnit:
    repo = tmp_path / "repo"
    source = repo / _REPO_REL
    source.parent.mkdir(parents=True)
    source.write_text(
        "package com.acme;\n"
        "\n"
        "public interface AuditRepository {\n"
        '    @Query(value = "select count(a) from AuditEvent a where a.path = :path",'
        " nativeQuery = false)\n"
        '    long aggregateApiCallsTotal(@Param("path") String path);\n'
        "\n"
        "    default long total(Session session) {"
        ' return session.createQuery("x").getSingleResult(); }\n'
        "}\n",
        encoding="utf-8",
    )
    return IndexUnit(
        unit_id="java:root", name="root", language="java", root_dir=repo, files=[source]
    )


def test_tier2_records_outermost_annotation_spans_acp_audit_repository(tmp_path: Path) -> None:
    tier2 = JavaPlugin().index_unit_tier2(_audit_repository_unit(tmp_path))
    assert tier2.annotation_spans == {_REPO_REL: [(4, 4, 4, 97), (5, 32, 5, 46)]}


def test_scip_refs_inside_query_and_param_annotations_are_type_or_read_not_call(
    tmp_path: Path,
) -> None:
    unit = _audit_repository_unit(tmp_path)
    tier2 = JavaPlugin().index_unit_tier2(unit)

    def occ(symbol: str, rng: list[int]) -> scip_pb2.Occurrence:
        return scip_pb2.Occurrence(symbol=symbol, range=rng)

    document = scip_pb2.Document(
        relative_path=_REPO_REL,
        language="java",
        occurrences=[
            occ(_SPRING_DATA + "jpa/repository/Query#", [3, 5, 10]),
            occ(_SPRING_DATA + "jpa/repository/Query#value().", [3, 11, 16]),
            occ(_SPRING_DATA + "jpa/repository/Query#nativeQuery().", [3, 77, 88]),
            occ(_SPRING_DATA + "repository/query/Param#", [4, 33, 38]),
            occ(_HIBERNATE + "Session#createQuery().", [6, 58, 69]),
        ],
    )
    scip_path = tmp_path / "index.scip"
    scip_path.write_bytes(scip_pb2.Index(documents=[document]).SerializeToString())

    res = ingest_scip(scip_path, unit, tier2_result=tier2)
    kinds = {(row["symbol_fqname"].rsplit(".", 1)[-1], row["ref_kind"]) for row in res.references}
    assert kinds == {
        ("Query", "type"),
        ("value", "read"),
        ("nativeQuery", "read"),
        ("Param", "type"),
        ("createQuery", "call"),
    }


def test_java_non_call_datastore_ref_is_evidence_only_acp_column_field(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    path = "src/AuditEvent.java"
    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": path,
                    "language": "java",
                    "sha256": "d" * 64,
                    "line_count": 40,
                    "module": "mod.audit",
                    "tier": "scip",
                    "ecosystem": "maven",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "com.acme.AuditEvent",
                    "name": "AuditEvent",
                    "kind": "class",
                    "file_path": path,
                    "start_line": 3,
                    "end_line": 20,
                    "body_sha256": "d" * 64,
                },
                {
                    "fqname": "com.acme.AuditEvent.purge",
                    "name": "purge",
                    "kind": "method",
                    "file_path": path,
                    "start_line": 22,
                    "end_line": 30,
                    "body_sha256": "d" * 64,
                },
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": path,
                    "line": 6,
                    "raw_symbol": "jakarta.persistence.Column.name",
                    "language": "java",
                    "ref_kind": "read",
                },
                {
                    "file_path": path,
                    "line": 25,
                    "raw_symbol": "jakarta.persistence.EntityManager.remove",
                    "language": "java",
                    "ref_kind": "call",
                },
            ]
        )
        graph = build_graph(store, repo)
    edges = {
        (edge["source"], edge["line"])
        for edge in graph["edges"]
        if edge["target"].startswith("ds:")
    }
    assert edges == {("sym:com.acme.AuditEvent.purge", 25)}
    evidence = {site for sink in graph["data_stores"] for site in sink.get("evidence", ())}
    assert {f"{path}:6", f"{path}:25"} <= evidence


def test_hibernate_validator_constraints_are_not_a_hibernate_datastore() -> None:
    assert classify_token_rule("org.hibernate.validator.constraints.URL", ecosystem="maven") is None
    assert classify_token_rule("org.hibernate.Session.persist", ecosystem="maven") is not None
    assert classify_token_rule("org.hibernate.validatorx.Probe", ecosystem="maven") is not None


def test_match_exclude_must_be_a_list_of_non_empty_strings() -> None:
    base = {
        "id": "repo:acme-store",
        "kind": "data_store",
        "boundary_kind": "sql",
        "label": "Acme store",
    }
    rule = _parse_boundary_rule(
        {**base, "match": {"package": "com.acme.store", "exclude": ["com.acme.store.Testing"]}},
        source="repo",
    )
    assert rule.exclude == ("com.acme.store.testing",)
    with pytest.raises(ValueError, match="exclude"):
        _parse_boundary_rule(
            {**base, "match": {"package": "com.acme.store", "exclude": "com.acme.store.x"}},
            source="repo",
        )
    with pytest.raises(ValueError, match="exclude"):
        _parse_boundary_rule(
            {**base, "match": {"package": "com.acme.store", "exclude": [" "]}}, source="repo"
        )
