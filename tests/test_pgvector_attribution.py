# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for pgvector entity/migration precision and inherited Spring Data write attribution."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.graph import _extract_vector_tables_from_sql, build_graph
from arch_indexer.store import IndexStore


def _svc_ref(
    fq: str, file_path: str, source: str, line_no: int, needle: str, kind: str, nth: int = 0
) -> dict[str, object]:
    """Build a reference row whose column points at ``needle`` in the real source line."""
    line = source.splitlines()[line_no - 1]
    col = -1
    for _ in range(nth + 1):
        col = line.index(needle, col + 1)
    return {
        "symbol_fqname": fq,
        "file_path": file_path,
        "line": line_no,
        "col": col,
        "ref_kind": kind,
    }


def test_extract_vector_tables_from_sql_only_marks_vector_column_tables() -> None:
    sql = """
    -- vector comment should be ignored
    CREATE EXTENSION IF NOT EXISTS vector;
    CREATE TABLE lsqm_auto_metadata_batches (id uuid PRIMARY KEY, status varchar(64));
    CREATE TABLE lsqm_auto_metadata_items (
        id uuid PRIMARY KEY,
        payload jsonb,
        vector_similarity double precision
    );
    CREATE TABLE lsqm_document_embeddings (
        id uuid PRIMARY KEY,
        model varchar(128) NOT NULL,
        embedding vector(1536) NOT NULL
    );
    ALTER TABLE lsqm_chunk_embeddings ALTER COLUMN embedding TYPE vector(768);
    ALTER TABLE lsqm_auto_metadata_batches ALTER COLUMN status SET NOT NULL;
    ALTER TABLE lsqm_auto_metadata_items ADD COLUMN kind text DEFAULT 'vector';
    CREATE TABLE IF NOT EXISTS "public"."quoted_embeddings" (
        id uuid PRIMARY KEY,
        embedding vector(1536) NOT NULL
    );
    ALTER TABLE IF EXISTS lsqm_if_exists_embeddings ALTER COLUMN embedding TYPE vector(768);
    ALTER TABLE "public"."lsqm_quoted_alter" ADD COLUMN embedding vector(768);
    ALTER TABLE lsqm_new_embeddings ADD COLUMN IF NOT EXISTS embedding vector(768);
    """
    assert _extract_vector_tables_from_sql(sql) == {
        "lsqm_document_embeddings",
        "lsqm_chunk_embeddings",
        "quoted_embeddings",
        "lsqm_if_exists_embeddings",
        "lsqm_quoted_alter",
        "lsqm_new_embeddings",
    }


def test_pgvector_precision_and_inherited_crud_repository_writes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    pkg = "com.acme.persistence.jpa"
    pkg_rel = "src/main/java/com/acme/persistence/jpa"
    (repo / pkg_rel).mkdir(parents=True)
    (repo / "db" / "migrations").mkdir(parents=True)

    (repo / "db" / "migrations" / "V35__init.sql").write_text(
        "CREATE EXTENSION IF NOT EXISTS vector;\n"
        "CREATE TABLE lsqm_auto_metadata_batches (id uuid PRIMARY KEY, status varchar(64));\n"
        "CREATE TABLE lsqm_auto_metadata_items (id uuid PRIMARY KEY, payload jsonb);\n"
        "CREATE TABLE lsqm_document_embeddings (id uuid PRIMARY KEY, embedding vector(1536));\n",
        encoding="utf-8",
    )
    (repo / pkg_rel / "ItemEntity.java").write_text(
        f'package {pkg};\n@Table(name = "lsqm_auto_metadata_items")\n'
        'public class ItemEntity {\n  @Column(columnDefinition = "jsonb")\n'
        "  private String payload;\n  private Double vectorSimilarity;\n}\n",
        encoding="utf-8",
    )
    (repo / pkg_rel / "EmbeddingEntity.java").write_text(
        f'package {pkg};\n@Table(name = "lsqm_document_embeddings")\n'
        "public class EmbeddingEntity {\n"
        '  @Column(name = "embedding", columnDefinition = "vector(1536)")\n'
        "  private float[] embedding;\n}\n",
        encoding="utf-8",
    )
    (repo / pkg_rel / "ItemRepository.java").write_text(
        f"package {pkg};\nimport {pkg}.EmbeddingEntity;\n"
        "public interface ItemRepository extends JpaRepository<ItemEntity, String> {\n"
        "  void findItemsByBatchId(String batchId);\n}\n",
        encoding="utf-8",
    )
    (repo / pkg_rel / "EmbeddingRepository.java").write_text(
        f"package {pkg};\n"
        "public interface EmbeddingRepository extends JpaRepository<EmbeddingEntity, String> {\n"
        "  void findNearestNeighbors(float[] query);\n}\n",
        encoding="utf-8",
    )
    svc_source = (
        f"package {pkg};\npublic class MetadataService {{\n"
        "  private final ItemRepository itemRepository;\n"
        "  private final EmbeddingRepository embeddingRepository;\n"
        "  public void saveEmbedding(EmbeddingEntity e) { embeddingRepository.save(e); }\n"
        "  public void queryAll(float[] q) {\n"
        "    embeddingRepository.findNearestNeighbors(q);\n"
        '    itemRepository.findItemsByBatchId("b1");\n'
        '    itemRepository.findById("i1");\n'
        "  }\n"
        "  public void saveByParam(EmbeddingRepository repo, EmbeddingEntity e) { repo.save(e); }\n"
        "}\n"
    )
    (repo / pkg_rel / "MetadataService.java").write_text(svc_source, encoding="utf-8")

    file_names = (
        "ItemEntity.java",
        "EmbeddingEntity.java",
        "ItemRepository.java",
        "EmbeddingRepository.java",
        "MetadataService.java",
    )
    files = [
        {
            "path": f"{pkg_rel}/{n}",
            "language": "java",
            "sha256": n,
            "line_count": 10,
            "module": "com.acme.persistence",
            "tier": "scip",
            "ecosystem": "maven",
        }
        for n in file_names
    ]

    def sym(fq: str, kind: str, fname: str, s: int, e: int) -> dict[str, object]:
        return {
            "fqname": fq,
            "name": fq.rsplit(".", 1)[-1],
            "kind": kind,
            "file_path": f"{pkg_rel}/{fname}",
            "start_line": s,
            "end_line": e,
            "body_sha256": fq,
        }

    symbols = [
        sym(f"{pkg}.ItemEntity", "class", "ItemEntity.java", 3, 7),
        sym(f"{pkg}.EmbeddingEntity", "class", "EmbeddingEntity.java", 3, 6),
        sym(f"{pkg}.ItemRepository", "interface", "ItemRepository.java", 3, 5),
        sym(f"{pkg}.ItemRepository.findItemsByBatchId", "method", "ItemRepository.java", 4, 4),
        sym(f"{pkg}.EmbeddingRepository", "interface", "EmbeddingRepository.java", 2, 4),
        sym(
            f"{pkg}.EmbeddingRepository.findNearestNeighbors",
            "method",
            "EmbeddingRepository.java",
            3,
            3,
        ),
        sym(f"{pkg}.MetadataService", "class", "MetadataService.java", 2, 12),
        sym(f"{pkg}.MetadataService.itemRepository", "variable", "MetadataService.java", 3, 3),
        sym(f"{pkg}.MetadataService.embeddingRepository", "variable", "MetadataService.java", 4, 4),
        sym(f"{pkg}.MetadataService.saveEmbedding", "method", "MetadataService.java", 5, 5),
        sym(f"{pkg}.MetadataService.queryAll", "method", "MetadataService.java", 6, 10),
        sym(f"{pkg}.MetadataService.saveByParam", "method", "MetadataService.java", 11, 11),
    ]
    relations = [
        {
            "source_fqname": f"{pkg}.{r}",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
            "kind": "extends",
            "file_path": f"{pkg_rel}/{r}.java",
            "line": ln,
            "tier": "scip",
        }
        for r, ln in (("ItemRepository", 3), ("EmbeddingRepository", 2))
    ]
    svc_file = f"{pkg_rel}/MetadataService.java"

    references = [
        # SCIP Java reports a declared type occurrence as a plain read, not "type".
        _svc_ref(f"{pkg}.ItemRepository", svc_file, svc_source, 3, "ItemRepository", "read"),
        _svc_ref(
            f"{pkg}.EmbeddingRepository", svc_file, svc_source, 4, "EmbeddingRepository", "read"
        ),
        _svc_ref(
            f"{pkg}.MetadataService.embeddingRepository",
            svc_file,
            svc_source,
            5,
            "embeddingRepository",
            "read",
        ),
        _svc_ref(
            "org.springframework.data.repository.CrudRepository.save",
            svc_file,
            svc_source,
            5,
            "save",
            "call",
            1,
        ),
        _svc_ref(
            f"{pkg}.EmbeddingRepository.findNearestNeighbors",
            svc_file,
            svc_source,
            7,
            "findNearestNeighbors",
            "call",
        ),
        _svc_ref(
            f"{pkg}.ItemRepository.findItemsByBatchId",
            svc_file,
            svc_source,
            8,
            "findItemsByBatchId",
            "call",
        ),
        _svc_ref(
            f"{pkg}.MetadataService.itemRepository",
            svc_file,
            svc_source,
            9,
            "itemRepository",
            "read",
        ),
        _svc_ref(
            "org.springframework.data.repository.CrudRepository.findById",
            svc_file,
            svc_source,
            9,
            "findById",
            "call",
        ),
        _svc_ref(
            f"{pkg}.EmbeddingRepository", svc_file, svc_source, 11, "EmbeddingRepository", "read"
        ),
        _svc_ref(
            "org.springframework.data.repository.CrudRepository.save",
            svc_file,
            svc_source,
            11,
            "save",
            "call",
            1,
        ),
    ]
    infra_rows = [
        {
            "file_path": "db/migrations/V35__init.sql",
            "kind": "sql_migration",
            "line": ln,
            "summary_json": json.dumps(payload),
        }
        for ln, payload in (
            (1, {"type": "extension", "name": "vector"}),
            (3, {"type": "table", "table": "lsqm_auto_metadata_items"}),
            (4, {"type": "table", "table": "lsqm_document_embeddings"}),
        )
    ]
    unresolved_refs = [
        {
            "file_path": svc_file,
            "line": 1,
            "raw_symbol": "org.springframework.stereotype.Service",
            "language": "java",
            "ref_kind": "import",
        }
    ]

    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=references,
            symbol_relations=relations,
            infra_artifacts=infra_rows,
            unresolved_refs=unresolved_refs,
        )
        graph = build_graph(store, repo)

    pgv_edges = [e for e in graph["edges"] if e["target"] == "ds:pgvector"]
    jpa_edges = [e for e in graph["edges"] if e["target"] == "ds:jpa"]
    save_sym = f"sym:{pkg}.MetadataService.saveEmbedding"
    save_by_param_sym = f"sym:{pkg}.MetadataService.saveByParam"
    query_sym = f"sym:{pkg}.MetadataService.queryAll"

    assert any(e["source"] == save_sym and e["kind"] == "writes" for e in pgv_edges)
    assert any(e["source"] == save_sym and e["kind"] == "writes" for e in jpa_edges)
    # A parameter declared with an in-repo repository type resolves the same way a field does.
    assert any(e["source"] == save_by_param_sym and e["kind"] == "writes" for e in pgv_edges)
    assert any(e["source"] == save_by_param_sym and e["kind"] == "writes" for e in jpa_edges)
    assert any(e["source"] == query_sym and e["kind"] == "reads" for e in pgv_edges)
    assert not any(e["source"] == query_sym and e["kind"] == "writes" for e in pgv_edges)

    query_jpa_reads = [e for e in jpa_edges if e["source"] == query_sym and e["kind"] == "reads"]
    assert len(query_jpa_reads) == 1
    sites = query_jpa_reads[0]["metadata"]["sites"]
    assert query_jpa_reads[0]["metadata"]["site_count"] == 3
    assert any(s.endswith(":8") for s in sites) and any(s.endswith(":9") for s in sites)
    assert not any(e["line"] in (8, 9) for e in pgv_edges)
    assert all(
        not (s.endswith(":8") or s.endswith(":9"))
        for e in pgv_edges
        for s in e.get("metadata", {}).get("sites", [])
    )


def test_inherited_crud_write_ignores_repository_field_right_of_call(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    pkg = "com.acme.persistence.jpa"
    pkg_rel = "src/main/java/com/acme/persistence/jpa"
    (repo / pkg_rel).mkdir(parents=True)
    (repo / pkg_rel / "ItemRepository.java").write_text(
        f"package {pkg};\n"
        "public interface ItemRepository extends JpaRepository<ItemEntity, String> {}\n",
        encoding="utf-8",
    )
    svc_source = (
        f"package {pkg};\npublic class Svc {{\n"
        "  private final ItemRepository itemRepository;\n"
        "  public void load(EmbeddingRepository r) {\n"
        '    r.save(itemRepository.findById("i1").get());\n'
        "  }\n}\n"
    )
    (repo / pkg_rel / "Svc.java").write_text(svc_source, encoding="utf-8")

    files = [
        {
            "path": f"{pkg_rel}/{n}",
            "language": "java",
            "sha256": n,
            "line_count": 7,
            "module": "com.acme.persistence",
            "tier": "scip",
            "ecosystem": "maven",
        }
        for n in ("ItemRepository.java", "Svc.java")
    ]

    def sym(fq: str, kind: str, fname: str, s: int, e: int) -> dict[str, object]:
        return {
            "fqname": fq,
            "name": fq.rsplit(".", 1)[-1],
            "kind": kind,
            "file_path": f"{pkg_rel}/{fname}",
            "start_line": s,
            "end_line": e,
            "body_sha256": fq,
        }

    symbols = [
        sym(f"{pkg}.ItemRepository", "interface", "ItemRepository.java", 2, 2),
        sym(f"{pkg}.Svc", "class", "Svc.java", 2, 7),
        sym(f"{pkg}.Svc.itemRepository", "variable", "Svc.java", 3, 3),
        sym(f"{pkg}.Svc.load", "method", "Svc.java", 4, 6),
    ]
    relations = [
        {
            "source_fqname": f"{pkg}.ItemRepository",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
            "kind": "extends",
            "file_path": f"{pkg_rel}/ItemRepository.java",
            "line": 2,
            "tier": "scip",
        }
    ]
    svc_file = f"{pkg_rel}/Svc.java"
    references = [
        _svc_ref(f"{pkg}.ItemRepository", svc_file, svc_source, 3, "ItemRepository", "type"),
        _svc_ref(
            "org.springframework.data.repository.CrudRepository.save",
            svc_file,
            svc_source,
            5,
            "save",
            "call",
        ),
        _svc_ref(f"{pkg}.Svc.itemRepository", svc_file, svc_source, 5, "itemRepository", "read"),
        _svc_ref(
            "org.springframework.data.repository.CrudRepository.findById",
            svc_file,
            svc_source,
            5,
            "findById",
            "call",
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
    assert not [e for e in jpa_edges if e["kind"] == "writes"]
    assert any(e["kind"] == "reads" and e["line"] == 5 for e in jpa_edges)


def test_kotlin_vector_repository_and_annotated_field_attribution(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    pkg = "com.acme.persistence.jpa"
    java_rel = "src/main/java/com/acme/persistence/jpa"
    kotlin_rel = "src/main/kotlin/com/acme/persistence/jpa"
    (repo / java_rel).mkdir(parents=True)
    (repo / kotlin_rel).mkdir(parents=True)

    (repo / java_rel / "EmbeddingEntity.java").write_text(
        f"package {pkg};\n"
        "public class EmbeddingEntity {\n"
        '  @Column(columnDefinition = "vector(1536)")\n'
        "  private float[] embedding;\n}\n",
        encoding="utf-8",
    )
    (repo / kotlin_rel / "EmbeddingRepository.kt").write_text(
        f"package {pkg}\n"
        "import org.springframework.data.jpa.repository.JpaRepository\n"
        "interface EmbeddingRepository : JpaRepository<EmbeddingEntity, UUID>\n",
        encoding="utf-8",
    )
    svc_source = (
        f"package {pkg};\npublic class Svc {{\n"
        "  @Autowired\n"
        "  private final EmbeddingRepository embeddingRepository;\n"
        "  public void save(EmbeddingEntity e) { embeddingRepository.save(e); }\n"
        "}\n"
    )
    (repo / java_rel / "Svc.java").write_text(svc_source, encoding="utf-8")

    files = [
        {
            "path": f"{java_rel}/EmbeddingEntity.java",
            "language": "java",
            "sha256": "entity",
            "line_count": 5,
            "module": "com.acme.persistence",
            "tier": "scip",
            "ecosystem": "maven",
        },
        {
            "path": f"{kotlin_rel}/EmbeddingRepository.kt",
            "language": "kotlin",
            "sha256": "repo",
            "line_count": 3,
            "module": "com.acme.persistence",
            "tier": "scip",
            "ecosystem": "maven",
        },
        {
            "path": f"{java_rel}/Svc.java",
            "language": "java",
            "sha256": "svc",
            "line_count": 6,
            "module": "com.acme.persistence",
            "tier": "scip",
            "ecosystem": "maven",
        },
    ]
    symbols = [
        {
            "fqname": f"{pkg}.EmbeddingEntity",
            "name": "EmbeddingEntity",
            "kind": "class",
            "file_path": f"{java_rel}/EmbeddingEntity.java",
            "start_line": 2,
            "end_line": 5,
            "body_sha256": "entity",
        },
        {
            "fqname": f"{pkg}.EmbeddingRepository",
            "name": "EmbeddingRepository",
            "kind": "interface",
            "file_path": f"{kotlin_rel}/EmbeddingRepository.kt",
            "start_line": 3,
            "end_line": 3,
            "body_sha256": "repo",
        },
        {
            "fqname": f"{pkg}.Svc",
            "name": "Svc",
            "kind": "class",
            "file_path": f"{java_rel}/Svc.java",
            "start_line": 2,
            "end_line": 6,
            "body_sha256": "svc",
        },
        {
            "fqname": f"{pkg}.Svc.embeddingRepository",
            "name": "embeddingRepository",
            "kind": "variable",
            "file_path": f"{java_rel}/Svc.java",
            "start_line": 3,
            "end_line": 4,
            "body_sha256": "field",
        },
        {
            "fqname": f"{pkg}.Svc.save",
            "name": "save",
            "kind": "method",
            "file_path": f"{java_rel}/Svc.java",
            "start_line": 5,
            "end_line": 5,
            "body_sha256": "method",
        },
    ]
    relations = [
        {
            "source_fqname": f"{pkg}.EmbeddingRepository",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
            "kind": "extends",
            "file_path": f"{kotlin_rel}/EmbeddingRepository.kt",
            "line": 3,
            "tier": "scip",
        }
    ]
    svc_file = f"{java_rel}/Svc.java"
    references = [
        _svc_ref(
            f"{pkg}.EmbeddingRepository", svc_file, svc_source, 4, "EmbeddingRepository", "type"
        ),
        _svc_ref(
            f"{pkg}.Svc.embeddingRepository", svc_file, svc_source, 5, "embeddingRepository", "read"
        ),
        _svc_ref(
            "org.springframework.data.repository.CrudRepository.save",
            svc_file,
            svc_source,
            5,
            "save",
            "call",
            1,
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

    pgv_writes = [
        e for e in graph["edges"] if e["target"] == "ds:pgvector" and e["kind"] == "writes"
    ]
    assert [e["source"] for e in pgv_writes] == [f"sym:{pkg}.Svc.save"]


def test_inherited_crud_write_uses_exact_syntactic_receiver(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    pkg = "com.acme.persistence.jpa"
    pkg_rel = "src/main/java/com/acme/persistence/jpa"
    (repo / pkg_rel).mkdir(parents=True)

    entity_source = (
        f"package {pkg};\n"
        "public class EmbeddingEntity {\n"
        '  @Column(columnDefinition = "vector(1536)")\n'
        "  private float[] embedding;\n}\n"
    )
    (repo / pkg_rel / "EmbeddingEntity.java").write_text(entity_source, encoding="utf-8")
    (repo / pkg_rel / "ItemEntity.java").write_text(
        f"package {pkg};\npublic class ItemEntity {{\n  private String id;\n}}\n",
        encoding="utf-8",
    )
    (repo / pkg_rel / "ItemRepository.java").write_text(
        f"package {pkg};\n"
        "public interface ItemRepository extends JpaRepository<ItemEntity, String> {}\n",
        encoding="utf-8",
    )
    (repo / pkg_rel / "EmbeddingRepository.java").write_text(
        f"package {pkg};\n"
        "public interface EmbeddingRepository extends JpaRepository<EmbeddingEntity, String> {}\n",
        encoding="utf-8",
    )
    (repo / pkg_rel / "RepositoryProvider.java").write_text(
        f"package {pkg};\n"
        "public class RepositoryProvider {\n"
        "  public EmbeddingRepository getRepo() { return null; }\n"
        "}\n",
        encoding="utf-8",
    )
    svc_source = (
        f"package {pkg};\n"
        "public class Svc {\n"
        "  private final ItemRepository itemRepository;\n"
        "  private final EmbeddingRepository embeddingRepository;\n"
        "  public void lambdaParam(EmbeddingRepository embeddingRepo) {\n"
        '    itemRepository.findById("i1").ifPresent(e -> embeddingRepo.delete(e));\n'
        "  }\n"
        "  public void unknownReceiver(Object unknownRepo) {\n"
        '    itemRepository.findById("i1").ifPresent(e -> unknownRepo.delete(e));\n'
        "  }\n"
        "  public void chainedReceiver(RepositoryProvider provider) {\n"
        "    provider.getRepo().save(new Object());\n"
        "  }\n"
        "  public void multiline(EmbeddingEntity e) {\n"
        "    embeddingRepository\n"
        "        .save(e);\n"
        "  }\n"
        "  public void thisReceiver(EmbeddingEntity e) {\n"
        "    this.embeddingRepository.save(e);\n"
        "  }\n"
        "}\n"
    )
    (repo / pkg_rel / "Svc.java").write_text(svc_source, encoding="utf-8")

    files = [
        {
            "path": f"{pkg_rel}/{n}",
            "language": "java",
            "sha256": n,
            "line_count": 21,
            "module": "com.acme.persistence",
            "tier": "scip",
            "ecosystem": "maven",
        }
        for n in (
            "EmbeddingEntity.java",
            "ItemEntity.java",
            "ItemRepository.java",
            "EmbeddingRepository.java",
            "RepositoryProvider.java",
            "Svc.java",
        )
    ]

    def sym(fq: str, kind: str, fname: str, s: int, e: int) -> dict[str, object]:
        return {
            "fqname": fq,
            "name": fq.rsplit(".", 1)[-1],
            "kind": kind,
            "file_path": f"{pkg_rel}/{fname}",
            "start_line": s,
            "end_line": e,
            "body_sha256": fq,
        }

    symbols = [
        sym(f"{pkg}.EmbeddingEntity", "class", "EmbeddingEntity.java", 2, 5),
        sym(f"{pkg}.ItemEntity", "class", "ItemEntity.java", 2, 4),
        sym(f"{pkg}.ItemRepository", "interface", "ItemRepository.java", 2, 2),
        sym(f"{pkg}.EmbeddingRepository", "interface", "EmbeddingRepository.java", 2, 2),
        sym(f"{pkg}.RepositoryProvider", "class", "RepositoryProvider.java", 2, 4),
        sym(f"{pkg}.RepositoryProvider.getRepo", "method", "RepositoryProvider.java", 3, 3),
        sym(f"{pkg}.Svc", "class", "Svc.java", 2, 21),
        sym(f"{pkg}.Svc.itemRepository", "variable", "Svc.java", 3, 3),
        sym(f"{pkg}.Svc.embeddingRepository", "variable", "Svc.java", 4, 4),
        sym(f"{pkg}.Svc.lambdaParam", "method", "Svc.java", 5, 7),
        sym(f"{pkg}.Svc.unknownReceiver", "method", "Svc.java", 8, 10),
        sym(f"{pkg}.Svc.chainedReceiver", "method", "Svc.java", 11, 13),
        sym(f"{pkg}.Svc.multiline", "method", "Svc.java", 14, 17),
        sym(f"{pkg}.Svc.thisReceiver", "method", "Svc.java", 18, 20),
    ]
    relations = [
        {
            "source_fqname": f"{pkg}.ItemRepository",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
            "kind": "extends",
            "file_path": f"{pkg_rel}/ItemRepository.java",
            "line": 2,
            "tier": "scip",
        },
        {
            "source_fqname": f"{pkg}.EmbeddingRepository",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
            "kind": "extends",
            "file_path": f"{pkg_rel}/EmbeddingRepository.java",
            "line": 2,
            "tier": "scip",
        },
    ]
    svc_file = f"{pkg_rel}/Svc.java"
    crud = "org.springframework.data.repository.CrudRepository"
    references = [
        _svc_ref(f"{pkg}.ItemRepository", svc_file, svc_source, 3, "ItemRepository", "type"),
        _svc_ref(
            f"{pkg}.EmbeddingRepository", svc_file, svc_source, 4, "EmbeddingRepository", "type"
        ),
        _svc_ref(
            f"{pkg}.EmbeddingRepository", svc_file, svc_source, 5, "EmbeddingRepository", "type"
        ),
        _svc_ref(f"{pkg}.Svc.itemRepository", svc_file, svc_source, 6, "itemRepository", "read"),
        _svc_ref(f"{crud}.findById", svc_file, svc_source, 6, "findById", "call"),
        _svc_ref(f"{crud}.delete", svc_file, svc_source, 6, "delete", "call"),
        _svc_ref(f"{pkg}.Svc.itemRepository", svc_file, svc_source, 9, "itemRepository", "read"),
        _svc_ref(f"{crud}.findById", svc_file, svc_source, 9, "findById", "call"),
        _svc_ref(f"{crud}.delete", svc_file, svc_source, 9, "delete", "call"),
        _svc_ref(
            f"{pkg}.RepositoryProvider", svc_file, svc_source, 11, "RepositoryProvider", "type"
        ),
        _svc_ref(f"{pkg}.RepositoryProvider.getRepo", svc_file, svc_source, 12, "getRepo", "call"),
        _svc_ref(f"{crud}.save", svc_file, svc_source, 12, "save", "call"),
        _svc_ref(
            f"{pkg}.Svc.embeddingRepository",
            svc_file,
            svc_source,
            15,
            "embeddingRepository",
            "read",
        ),
        _svc_ref(f"{crud}.save", svc_file, svc_source, 16, "save", "call"),
        _svc_ref(
            f"{pkg}.Svc.embeddingRepository",
            svc_file,
            svc_source,
            19,
            "embeddingRepository",
            "read",
        ),
        _svc_ref(f"{crud}.save", svc_file, svc_source, 19, "save", "call"),
    ]

    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=references,
            symbol_relations=relations,
        )
        graph = build_graph(store, repo)

    boundary_edges = [
        e for e in graph["edges"] if e["target"].startswith(("ds:", "ext:", "svc:", "res:"))
    ]
    pgv_writes = [
        e for e in boundary_edges if e["target"] == "ds:pgvector" and e["kind"] == "writes"
    ]
    lambda_sym = f"sym:{pkg}.Svc.lambdaParam"
    unknown_sym = f"sym:{pkg}.Svc.unknownReceiver"
    chained_sym = f"sym:{pkg}.Svc.chainedReceiver"
    multiline_sym = f"sym:{pkg}.Svc.multiline"
    this_sym = f"sym:{pkg}.Svc.thisReceiver"

    lambda_pgv = [e for e in pgv_writes if e["source"] == lambda_sym]
    assert lambda_pgv and lambda_pgv[0]["line"] == 6
    assert any(
        e["source"] == lambda_sym and e["target"] == "ds:jpa" and e["kind"] == "writes"
        for e in boundary_edges
    )
    assert any(
        e["source"] == lambda_sym and e["target"] == "ds:jpa" and e["kind"] == "reads"
        for e in boundary_edges
    )

    assert not [e for e in boundary_edges if e["source"] == unknown_sym and e["kind"] == "writes"]
    assert any(
        e["source"] == unknown_sym and e["target"] == "ds:jpa" and e["kind"] == "reads"
        for e in boundary_edges
    )

    assert not [e for e in boundary_edges if e["source"] == chained_sym]

    multiline_pgv = [e for e in pgv_writes if e["source"] == multiline_sym]
    assert multiline_pgv and multiline_pgv[0]["line"] == 16

    assert any(e["source"] == this_sym for e in pgv_writes)


def test_inherited_crud_writes_across_multiple_field_files(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    pkg = "com.acme.persistence.jpa"
    pkg_rel = "src/main/java/com/acme/persistence/jpa"
    (repo / pkg_rel).mkdir(parents=True)

    (repo / pkg_rel / "EmbeddingEntity.java").write_text(
        f"package {pkg};\n"
        "public class EmbeddingEntity {\n"
        '  @Column(columnDefinition = "vector(1536)")\n'
        "  private float[] embedding;\n}\n",
        encoding="utf-8",
    )
    (repo / pkg_rel / "ItemEntity.java").write_text(
        f"package {pkg};\npublic class ItemEntity {{\n  private String id;\n}}\n",
        encoding="utf-8",
    )
    (repo / pkg_rel / "ItemRepository.java").write_text(
        f"package {pkg};\n"
        "public interface ItemRepository extends JpaRepository<ItemEntity, String> {}\n",
        encoding="utf-8",
    )
    (repo / pkg_rel / "EmbeddingRepository.java").write_text(
        f"package {pkg};\n"
        "public interface EmbeddingRepository extends JpaRepository<EmbeddingEntity, String> {}\n",
        encoding="utf-8",
    )
    first_source = (
        f"package {pkg};\n"
        "public class FirstSvc {\n"
        "  private final ItemRepository itemRepository;\n"
        "  public void persistItem(Object e) { itemRepository.save(e); }\n"
        "}\n"
    )
    (repo / pkg_rel / "FirstSvc.java").write_text(first_source, encoding="utf-8")
    second_source = (
        f"package {pkg};\n"
        "public class SecondSvc {\n"
        "  private final EmbeddingRepository embeddingRepository;\n"
        "  public void persistEmbedding(EmbeddingEntity e) { embeddingRepository.save(e); }\n"
        "}\n"
    )
    (repo / pkg_rel / "SecondSvc.java").write_text(second_source, encoding="utf-8")
    web_rel = "web/app.ts"
    (repo / web_rel).parent.mkdir(parents=True, exist_ok=True)
    (repo / web_rel).write_text("export const itemCache = {};\n", encoding="utf-8")

    files = [
        {
            "path": f"{pkg_rel}/{n}",
            "language": "java",
            "sha256": n,
            "line_count": 5,
            "module": "com.acme.persistence",
            "tier": "scip",
            "ecosystem": "maven",
        }
        for n in (
            "EmbeddingEntity.java",
            "ItemEntity.java",
            "ItemRepository.java",
            "EmbeddingRepository.java",
            "FirstSvc.java",
            "SecondSvc.java",
        )
    ]
    files.append(
        {
            "path": web_rel,
            "language": "typescript",
            "sha256": "web",
            "line_count": 1,
            "module": "web",
            "tier": "tier2",
            "ecosystem": "npm",
        }
    )

    def sym(fq: str, kind: str, fname: str, s: int, e: int) -> dict[str, object]:
        return {
            "fqname": fq,
            "name": fq.rsplit(".", 1)[-1],
            "kind": kind,
            "file_path": f"{pkg_rel}/{fname}",
            "start_line": s,
            "end_line": e,
            "body_sha256": fq,
        }

    symbols = [
        sym(f"{pkg}.EmbeddingEntity", "class", "EmbeddingEntity.java", 2, 5),
        sym(f"{pkg}.ItemEntity", "class", "ItemEntity.java", 2, 4),
        sym(f"{pkg}.ItemRepository", "interface", "ItemRepository.java", 2, 2),
        sym(f"{pkg}.EmbeddingRepository", "interface", "EmbeddingRepository.java", 2, 2),
        sym(f"{pkg}.FirstSvc", "class", "FirstSvc.java", 2, 5),
        sym(f"{pkg}.FirstSvc.itemRepository", "variable", "FirstSvc.java", 3, 3),
        {
            "fqname": "web.app.itemCache",
            "name": "itemCache",
            "kind": "variable",
            "file_path": web_rel,
            "start_line": 1,
            "end_line": 1,
            "body_sha256": "cache",
        },
        sym(f"{pkg}.FirstSvc.persistItem", "method", "FirstSvc.java", 4, 4),
        sym(f"{pkg}.SecondSvc", "class", "SecondSvc.java", 2, 5),
        sym(f"{pkg}.SecondSvc.embeddingRepository", "variable", "SecondSvc.java", 3, 3),
        sym(f"{pkg}.SecondSvc.persistEmbedding", "method", "SecondSvc.java", 4, 4),
    ]
    relations = [
        {
            "source_fqname": f"{pkg}.ItemRepository",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
            "kind": "extends",
            "file_path": f"{pkg_rel}/ItemRepository.java",
            "line": 2,
            "tier": "scip",
        },
        {
            "source_fqname": f"{pkg}.EmbeddingRepository",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
            "kind": "extends",
            "file_path": f"{pkg_rel}/EmbeddingRepository.java",
            "line": 2,
            "tier": "scip",
        },
    ]
    first_file = f"{pkg_rel}/FirstSvc.java"
    second_file = f"{pkg_rel}/SecondSvc.java"
    crud_save = "org.springframework.data.repository.CrudRepository.save"
    references = [
        _svc_ref(f"{pkg}.ItemRepository", first_file, first_source, 3, "ItemRepository", "type"),
        _svc_ref(
            f"{pkg}.FirstSvc.itemRepository", first_file, first_source, 4, "itemRepository", "read"
        ),
        _svc_ref(crud_save, first_file, first_source, 4, "save", "call"),
        _svc_ref(
            f"{pkg}.EmbeddingRepository",
            second_file,
            second_source,
            3,
            "EmbeddingRepository",
            "type",
        ),
        _svc_ref(
            f"{pkg}.SecondSvc.embeddingRepository",
            second_file,
            second_source,
            4,
            "embeddingRepository",
            "read",
        ),
        _svc_ref(crud_save, second_file, second_source, 4, "save", "call"),
    ]

    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=references,
            symbol_relations=relations,
        )
        graph = build_graph(store, repo)

    writes = [e for e in graph["edges"] if e["kind"] == "writes"]
    first_writes = [e for e in writes if e["source"] == f"sym:{pkg}.FirstSvc.persistItem"]
    second_writes = [e for e in writes if e["source"] == f"sym:{pkg}.SecondSvc.persistEmbedding"]
    assert {e["target"] for e in first_writes} == {"ds:jpa"}
    assert {e["target"] for e in second_writes} == {"ds:jpa", "ds:pgvector"}
