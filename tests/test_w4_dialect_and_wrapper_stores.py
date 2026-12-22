# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-W4-8b: all-dialects SQL propagation, embeds & @Mapper/@Cacheable seeding,
and multi-hop wrapper/singleton attribution.
"""

from __future__ import annotations

from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.graph import load_graph


def _index_repo(tmp_path: Path, name: str, files: dict[str, str]) -> dict:
    repo = tmp_path / name
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    cache_dir = tmp_path / f"{name}_cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache_dir)])
    assert rc in (0, 2)
    return load_graph(repo / "docs" / "graph.json")


def _ds_map(graph: dict) -> dict[str, dict]:
    return {ds["id"]: ds for ds in graph.get("data_stores", [])}


def _ds_evidence(graph: dict, ds_id: str) -> set[str]:
    ds = _ds_map(graph).get(ds_id)
    return set(ds.get("evidence") or ()) if ds else set()


def test_go_embeds_in_repo_sql_repository_propagates_to_consumer(tmp_path: Path) -> None:
    """In-repo Go embeds (sqlRepository -> userRepository -> service) propagates ds:sqlite."""
    graph = _index_repo(
        tmp_path,
        "go_embeds_repo",
        {
            "go.mod": "module example.com/navidrome\n\ngo 1.23\n",
            "persistence/sql_base.go": (
                "package persistence\n\n"
                'import _ "github.com/mattn/go-sqlite3"\n'
                'import "database/sql"\n\n'
                "type sqlRepository struct {\n"
                "\tdb *sql.DB\n"
                "}\n\n"
                "func (r *sqlRepository) querySQL(q string) {\n"
                "\t_, _ = r.db.Query(q)\n"
                "}\n"
            ),
            "persistence/user_repository.go": (
                "package persistence\n\n"
                "type userRepository struct {\n"
                "\tsqlRepository\n"
                "}\n\n"
                "func (r *userRepository) GetAll() {\n"
                '\tr.querySQL("SELECT * FROM users")\n'
                "}\n"
            ),
            "core/users.go": (
                "package core\n\n"
                'import "example.com/navidrome/persistence"\n\n'
                "type UserService struct {\n"
                "\trepo *persistence.userRepository\n"
                "}\n\n"
                "func (s *UserService) ListUsers() {\n"
                "\ts.repo.GetAll()\n"
                "}\n"
            ),
        },
    )
    ev = _ds_evidence(graph, "ds:sqlite")
    assert any(item.startswith("core/users.go:") for item in ev), f"Expected core/users.go in {ev}"


def test_go_embeds_external_pocketbase_classifies_struct_and_callers(tmp_path: Path) -> None:
    """Embedding external *pocketbase.PocketBase classifies the struct and callers as ds:sqlite."""
    graph = _index_repo(
        tmp_path,
        "go_embeds_pb",
        {
            "go.mod": "module example.com/beszel\n\ngo 1.23\n",
            "internal/hub/hub.go": (
                "package hub\n\n"
                'import "github.com/pocketbase/pocketbase"\n\n'
                "type Hub struct {\n"
                "\t*pocketbase.PocketBase\n"
                "}\n\n"
                "func (h *Hub) Sync() error {\n"
                "\treturn nil\n"
                "}\n"
            ),
            "cmd/main.go": (
                "package main\n\n"
                'import "example.com/beszel/internal/hub"\n\n'
                "func run(h *hub.Hub) {\n"
                "\t_ = h.Sync()\n"
                "}\n"
            ),
        },
    )
    ev = _ds_evidence(graph, "ds:sqlite")
    assert any(item.startswith("internal/hub/hub.go:") for item in ev), f"Expected hub.go in {ev}"
    assert any(item.startswith("cmd/main.go:") for item in ev), f"Expected cmd/main.go in {ev}"


def test_java_mybatis_mapper_and_sqlite_propagation(tmp_path: Path) -> None:
    """@Mapper with org.apache.ibatis import seeds ds:mybatis and co-attributes ds:sqlite."""
    graph = _index_repo(
        tmp_path,
        "java_mybatis",
        {
            "src/main/resources/application.properties": (
                "spring.datasource.url=jdbc:sqlite:data.db\n"
            ),
            "src/main/java/com/acme/repo/UserMapper.java": (
                "package com.acme.repo;\n\n"
                "import org.apache.ibatis.annotations.Mapper;\n"
                "import org.apache.ibatis.annotations.Select;\n\n"
                "@Mapper\n"
                "public interface UserMapper {\n"
                '    @Select("SELECT * FROM users")\n'
                "    Object findAll();\n"
                "}\n"
            ),
            "src/main/java/com/acme/service/UserService.java": (
                "package com.acme.service;\n\n"
                "import com.acme.repo.UserMapper;\n\n"
                "public class UserService {\n"
                "    private final UserMapper mapper;\n"
                "    public UserService(UserMapper mapper) { this.mapper = mapper; }\n"
                "    public Object list() { return mapper.findAll(); }\n"
                "}\n"
            ),
        },
    )
    ds = _ds_map(graph)
    assert "ds:mybatis" in ds
    assert "ds:sqlite" in ds
    sqlite_ev = _ds_evidence(graph, "ds:sqlite")
    assert any("UserMapper.java:" in item for item in sqlite_ev), (
        f"Expected UserMapper.java in {sqlite_ev}"
    )
    assert any("UserService.java:" in item for item in sqlite_ev), (
        f"Expected UserService.java in {sqlite_ev}"
    )


def test_java_mapstruct_mapper_negative_no_mybatis(tmp_path: Path) -> None:
    """MapStruct @Mapper without org.apache.ibatis import must NOT emit ds:mybatis."""
    graph = _index_repo(
        tmp_path,
        "java_mapstruct",
        {
            "src/main/java/com/acme/dto/UserMapper.java": (
                "package com.acme.dto;\n\n"
                "import org.mapstruct.Mapper;\n\n"
                "@Mapper\n"
                "public interface UserMapper {\n"
                "    Object toDto(Object entity);\n"
                "}\n"
            ),
        },
    )
    ds = _ds_map(graph)
    assert "ds:mybatis" not in ds


def test_java_spring_cacheable_emits_ds_cache(tmp_path: Path) -> None:
    """@Cacheable/@CachePut/@CacheEvict guarded by org.springframework.cache emits ds:cache."""
    graph = _index_repo(
        tmp_path,
        "java_cacheable",
        {
            "src/main/java/com/acme/VetResource.java": (
                "package com.acme;\n\n"
                "import org.springframework.cache.annotation.Cacheable;\n\n"
                "public class VetResource {\n"
                '    @Cacheable("vets")\n'
                "    public Object listVets() {\n"
                "        return null;\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    ev = _ds_evidence(graph, "ds:cache")
    assert "src/main/java/com/acme/VetResource.java:6" in ev, f"Expected line 6 in {ev}"


def test_jpa_with_hsqldb_co_attributes_ds_hsqldb(tmp_path: Path) -> None:
    """JPA repository in an HSQLDB-configured unit co-attributes ds:hsqldb."""
    graph = _index_repo(
        tmp_path,
        "java_jpa_hsqldb",
        {
            "pom.xml": (
                "<project><dependencies>"
                "<dependency><groupId>org.hsqldb</groupId><artifactId>hsqldb</artifactId></dependency>"
                "</dependencies></project>\n"
            ),
            "src/main/java/com/acme/VetRepository.java": (
                "package com.acme;\n\n"
                "import org.springframework.data.jpa.repository.JpaRepository;\n\n"
                "public interface VetRepository extends JpaRepository<Object, Long> {}\n"
            ),
            "src/main/java/com/acme/VetService.java": (
                "package com.acme;\n\n"
                "public class VetService {\n"
                "    private final VetRepository repo;\n"
                "    public VetService(VetRepository repo) { this.repo = repo; }\n"
                "    public Object all() { return repo.findAll(); }\n"
                "}\n"
            ),
        },
    )
    ds = _ds_map(graph)
    assert "ds:jpa" in ds
    assert "ds:hsqldb" in ds
    hsqldb_ev = _ds_evidence(graph, "ds:hsqldb")
    assert any("VetService.java:" in item for item in hsqldb_ev), (
        f"Expected VetService.java in {hsqldb_ev}"
    )


def test_multi_dialect_unit_co_attributes_all_configured_sql_dialects(tmp_path: Path) -> None:
    """Generic SQL/ORM sites co-attribute ALL configured concrete SQL dialects in their unit."""
    graph = _index_repo(
        tmp_path,
        "multi_dialect_go",
        {
            "go.mod": "module example.com/gotify\n\ngo 1.23\n",
            "database/database.go": (
                "package database\n\n"
                'import _ "gorm.io/driver/sqlite"\n'
                'import _ "gorm.io/driver/mysql"\n'
                'import _ "gorm.io/driver/postgres"\n'
                'import "gorm.io/gorm"\n\n'
                "type GormDatabase struct { DB *gorm.DB }\n"
            ),
            "database/message.go": (
                "package database\n\n"
                "func (d *GormDatabase) CreateMessage(m any) {\n"
                "\td.DB.Create(m)\n"
                "}\n"
            ),
        },
    )
    for dialect_id in ("ds:sqlite", "ds:mysql", "ds:postgres"):
        ev = _ds_evidence(graph, dialect_id)
        assert any("database/message.go:" in item for item in ev), (
            f"Expected database/message.go in {dialect_id}: {ev}"
        )


def test_non_sql_stores_never_rewritten_to_sql_dialects(tmp_path: Path) -> None:
    """Non-SQL stores (s3, redis, filesystem) are never rewritten or expanded to SQL dialects."""
    graph = _index_repo(
        tmp_path,
        "non_sql_untouched",
        {
            "src/main/resources/application.properties": (
                "spring.datasource.url=jdbc:sqlite:dev.db\n"
                "spring.redis.url=redis://localhost:6379/0\n"
            ),
            "src/main/java/com/acme/StorageService.java": (
                "package com.acme;\n\n"
                "import java.nio.file.Files;\n"
                "import java.nio.file.Path;\n"
                "import software.amazon.awssdk.services.s3.S3Client;\n\n"
                "public class StorageService {\n"
                "    public void save(S3Client s3, Path p) throws Exception {\n"
                '        Files.writeString(p, "ok");\n'
                "        s3.putObject(null, null);\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    sqlite_ev = _ds_evidence(graph, "ds:sqlite")
    assert not any("StorageService.java:" in item for item in sqlite_ev), (
        f"Non-SQL StorageService.java must not be rewritten to ds:sqlite: {sqlite_ev}"
    )
    ds = _ds_map(graph)
    assert "ds:redis" in ds
    assert "ds:filesystem" in ds
    assert "ds:s3" in ds


def test_ts_exported_singletons_propagate_to_consumers(tmp_path: Path) -> None:
    """Exported TS singletons (clickhouse, prisma, redis, knex) propagate to importing files."""
    graph = _index_repo(
        tmp_path,
        "ts_singletons",
        {
            "package.json": (
                '{"name": "app", "dependencies": {'
                '"@clickhouse/client": "1.0.0", '
                '"@prisma/client": "5.0.0", '
                '"ioredis": "5.0.0", '
                '"knex": "3.0.0"'
                "}}\n"
            ),
            "lib/clickhouse.ts": (
                'import { createClient } from "@clickhouse/client";\n'
                "export const clickhouse = createClient({});\n"
            ),
            "lib/prisma.ts": (
                'import { PrismaClient } from "@prisma/client";\n'
                "export const prisma = new PrismaClient();\n"
            ),
            "lib/redis.ts": ('import Redis from "ioredis";\nexport const redis = new Redis();\n'),
            "lib/knex.ts": ('import knex from "knex";\nexport const client = knex({});\n'),
            "queries/saveEvent.ts": (
                'import { clickhouse } from "../lib/clickhouse";\n'
                'import { prisma } from "../lib/prisma";\n'
                'import { redis } from "../lib/redis";\n'
                'import { client } from "../lib/knex";\n\n'
                "export async function saveEvent() {\n"
                "    await clickhouse.query({});\n"
                "    await prisma.website.findUnique({});\n"
                '    await redis.get("k");\n'
                '    await client.raw("SELECT 1");\n'
                "}\n"
            ),
        },
    )
    for ds_id in ("ds:clickhouse", "ds:prisma", "ds:redis", "ds:knex"):
        ev = _ds_evidence(graph, ds_id)
        assert any("queries/saveEvent.ts:" in item for item in ev), (
            f"Expected queries/saveEvent.ts in {ds_id}: {ev}"
        )


def test_shared_interface_implementers_do_not_cross_contaminate_stores(tmp_path: Path) -> None:
    """Two classes implementing a shared interface must not inherit each other's datastores."""
    graph = _index_repo(
        tmp_path,
        "shared_iface_stores",
        {
            "package.json": (
                '{"name": "app", "dependencies": {"ioredis": "5.0.0", "better-sqlite3": "9.0.0"}}\n'
            ),
            "stores/cache_store.ts": (
                "export interface CacheStore {\n"
                "    get(key: string): string | null;\n"
                "}\n"
            ),
            "stores/redis_repo.ts": (
                'import Redis from "ioredis";\n'
                'import { CacheStore } from "./cache_store";\n\n'
                "export class RedisCacheRepository implements CacheStore {\n"
                "    private client = new Redis();\n"
                "    get(key: string): string | null { return String(this.client.get(key)); }\n"
                "}\n"
            ),
            "stores/sqlite_repo.ts": (
                'import Database from "better-sqlite3";\n'
                'import { CacheStore } from "./cache_store";\n\n'
                "export class SqliteCacheRepository implements CacheStore {\n"
                '    private db = new Database("app.db");\n'
                '    get(key: string): string | null { return String(this.db.prepare("SELECT ?").get(key)); }\n'
                "}\n"
            ),
            "services/redis_consumer.ts": (
                'import { RedisCacheRepository } from "../stores/redis_repo";\n\n'
                "export function readRedis() {\n"
                "    const repo = new RedisCacheRepository();\n"
                '    return repo.get("k");\n'
                "}\n"
            ),
            "services/sqlite_consumer.ts": (
                'import { SqliteCacheRepository } from "../stores/sqlite_repo";\n\n'
                "export function readSqlite() {\n"
                "    const repo = new SqliteCacheRepository();\n"
                '    return repo.get("k");\n'
                "}\n"
            ),
        },
    )
    redis_ev = _ds_evidence(graph, "ds:redis")
    sqlite_ev = _ds_evidence(graph, "ds:sqlite")
    assert any("services/redis_consumer.ts:" in item for item in redis_ev), (
        f"Expected services/redis_consumer.ts in ds:redis: {redis_ev}"
    )
    assert not any("services/sqlite_consumer.ts:" in item for item in redis_ev), (
        f"services/sqlite_consumer.ts must not inherit ds:redis via CacheStore: {redis_ev}"
    )
    assert any("services/sqlite_consumer.ts:" in item for item in sqlite_ev), (
        f"Expected services/sqlite_consumer.ts in ds:sqlite: {sqlite_ev}"
    )
    assert not any("services/redis_consumer.ts:" in item for item in sqlite_ev), (
        f"services/redis_consumer.ts must not inherit ds:sqlite via CacheStore: {sqlite_ev}"
    )


def test_java_fqn_annotations_accepted_without_import(tmp_path: Path) -> None:
    """Fully-qualified @Mapper and @Cacheable annotations are accepted without an import."""
    graph = _index_repo(
        tmp_path,
        "java_fqn_annotations",
        {
            "src/main/java/com/acme/repo/UserMapper.java": (
                "package com.acme.repo;\n\n"
                "@org.apache.ibatis.annotations.Mapper\n"
                "public interface UserMapper {\n"
                "    Object findAll();\n"
                "}\n"
            ),
            "src/main/java/com/acme/VetResource.java": (
                "package com.acme;\n\n"
                "public class VetResource {\n"
                '    @org.springframework.cache.annotation.Cacheable("vets")\n'
                "    public Object listVets() {\n"
                "        return null;\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    ds = _ds_map(graph)
    assert "ds:mybatis" in ds
    assert "ds:cache" in ds
    assert "src/main/java/com/acme/repo/UserMapper.java:3" in _ds_evidence(graph, "ds:mybatis")
    assert "src/main/java/com/acme/VetResource.java:4" in _ds_evidence(graph, "ds:cache")


def test_ordinary_helper_function_does_not_propagate_stores_to_callers(tmp_path: Path) -> None:
    """Ordinary helper functions touching a datastore must not attribute stores to cross-file callers."""
    graph = _index_repo(
        tmp_path,
        "helper_fn_no_propagate",
        {
            "package.json": '{"name": "app", "dependencies": {"@prisma/client": "5.0.0"}}\n',
            "lib/prisma.ts": (
                'import { PrismaClient } from "@prisma/client";\n'
                "export const prisma = new PrismaClient();\n"
            ),
            "services/user_helper.ts": (
                'import { prisma } from "../lib/prisma";\n\n'
                "export async function getUser(id: string) {\n"
                "    return prisma.user.findUnique({ where: { id } });\n"
                "}\n"
            ),
            "routes/user_controller.ts": (
                'import { getUser } from "../services/user_helper";\n\n'
                "export async function handleGetUser(id: string) {\n"
                "    return getUser(id);\n"
                "}\n"
            ),
        },
    )
    prisma_ev = _ds_evidence(graph, "ds:prisma")
    assert any("services/user_helper.ts:" in item for item in prisma_ev), (
        f"Expected services/user_helper.ts in ds:prisma: {prisma_ev}"
    )
    assert not any("routes/user_controller.ts:" in item for item in prisma_ev), (
        f"routes/user_controller.ts must not receive direct ds:prisma evidence from getUser(): {prisma_ev}"
    )


def _jpa_module(name: str, dialect_url: str) -> dict[str, str]:
    pkg = name.replace("-", "")
    base = f"{name}/src/main/java/com/acme/{pkg}"
    return {
        f"{name}/pom.xml": (
            "<project><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId>"
            f"<artifactId>{name}</artifactId><version>1</version><dependencies><dependency>"
            "<groupId>org.springframework.boot</groupId>"
            "<artifactId>spring-boot-starter-data-jpa</artifactId>"
            "</dependency></dependencies></project>\n"
        ),
        f"{name}/src/main/resources/application.properties": (
            f"spring.datasource.url={dialect_url}\n"
        ),
        f"{base}/OwnerRepository.java": (
            f"package com.acme.{pkg};\n"
            "import org.springframework.data.jpa.repository.JpaRepository;\n"
            "public interface OwnerRepository extends JpaRepository<Object, Integer> {}\n"
        ),
        f"{base}/OwnerService.java": (
            f"package com.acme.{pkg};\n"
            "public class OwnerService {\n"
            "  private final OwnerRepository repo;\n"
            "  public OwnerService(OwnerRepository repo) { this.repo = repo; }\n"
            "  public Object all() { return repo.findAll(); }\n"
            "}\n"
        ),
    }


def test_sql_dialect_propagation_is_scoped_to_each_modules_own_config(tmp_path: Path) -> None:
    """Each Maven module's JPA sites get only the dialect configured in that module.

    Oracle: the per-unit contract of dialect co-attribution — a module configured for
    postgres must not be reported as talking to the sibling module's mysql database.
    """
    files = _jpa_module("svc-a", "jdbc:postgresql://localhost/db")
    files.update(_jpa_module("svc-b", "jdbc:mysql://localhost/db"))
    graph = _index_repo(tmp_path, "multi_module_dialects", files)
    pg_ev = _ds_evidence(graph, "ds:postgres")
    my_ev = _ds_evidence(graph, "ds:mysql")
    svc_a = "svc-a/src/main/java/com/acme/svca/OwnerService.java:"
    svc_b = "svc-b/src/main/java/com/acme/svcb/OwnerService.java:"
    assert any(item.startswith(svc_a) for item in pg_ev), pg_ev
    assert any(item.startswith(svc_b) for item in my_ev), my_ev
    assert not any(item.startswith(svc_a) for item in my_ev), my_ev
    assert not any(item.startswith(svc_b) for item in pg_ev), pg_ev
