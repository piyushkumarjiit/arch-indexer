# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for polyglot request_calls allowlists and token-boundary write-verb matching."""

from __future__ import annotations

import pytest

from arch_indexer.core.graph_rules import edge_kind_for_token
from arch_indexer.core.rule_engine import (
    classify_with_rules,
    edge_kind_for_boundary_rule,
    is_request_call,
    is_write_verb_name,
    load_builtin_boundary_rules,
)

_BUILTIN_RULES = load_builtin_boundary_rules()
_RULES_BY_ID = {r.id: r for r in _BUILTIN_RULES}


def test_httpx_request_calls_allowlist() -> None:
    rule = _RULES_BY_ID["builtin:httpx"]
    assert not is_request_call(rule, "httpx.Request")
    assert not is_request_call(rule, "httpx.Client")
    assert is_request_call(rule, "httpx.get")
    assert is_request_call(rule, "httpx.AsyncClient.get")
    assert is_request_call(rule, "httpx.Client.post")
    assert is_request_call(rule, "httpx.send")


def test_httpx_scip_resolved_module_functions_allowlisted() -> None:
    """SCIP resolves ``httpx.get`` to its defining module ``httpx._api``."""
    rule = _RULES_BY_ID["builtin:httpx"]
    assert is_request_call(rule, "httpx._api.get")
    assert is_request_call(rule, "httpx._api.post")
    assert is_request_call(rule, "httpx._api.request")
    assert is_request_call(rule, "httpx._api.stream")
    assert is_request_call(rule, "httpx._client.AsyncClient.get")


def test_requests_request_calls_allowlist() -> None:
    rule = _RULES_BY_ID["builtin:requests"]
    assert not is_request_call(rule, "requests.Request")
    assert not is_request_call(rule, "requests.Session")
    assert is_request_call(rule, "requests.post")
    assert is_request_call(rule, "requests.Session.send")
    assert is_request_call(rule, "requests.api.get")


def test_go_net_http_builder_rules_removed_and_client_allowlisted() -> None:
    assert classify_with_rules("net/http.NewRequest", _BUILTIN_RULES, ecosystem="go") is None
    assert (
        classify_with_rules("net/http.NewRequestWithContext", _BUILTIN_RULES, ecosystem="go")
        is None
    )

    client_rule = _RULES_BY_ID["builtin:go.net.http.client"]
    assert is_request_call(client_rule, "net/http.Client.Do")
    assert is_request_call(client_rule, "net/http.Client.Get")
    assert not is_request_call(client_rule, "net/http.Client")

    default_client_rule = _RULES_BY_ID["builtin:go.net.http.defaultclient"]
    assert is_request_call(default_client_rule, "net/http.DefaultClient.Do")

    get_rule = classify_with_rules("net/http.Get", _BUILTIN_RULES, ecosystem="go")
    assert get_rule is not None
    assert get_rule.id == "builtin:go.net.http.get"


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        ("UserRepository.findFirstByOrderByCreatedAtAsc", "reads"),
        ("UserRepository.getUpdatedUsers", "reads"),
        ("UserRepository.countByDeletedFalse", "reads"),
        ("OrderRepository.createOrder", "writes"),
        ("OrderRepository.saveAll", "writes"),
        ("s.db.ExecContext", "writes"),
        ("database/sql.DB.ExecContext", "writes"),
        ("database/sql.DB.QueryContext", "reads"),
        ("redis.setex", "writes"),
        ("redis.get", "reads"),
        ("JdbcTemplate.batchUpdate", "writes"),
        ("collection.bulkWrite", "writes"),
        ("collection.findOneAndUpdate", "writes"),
        ("collection.findAndModify", "writes"),
        ("collection.findOneAndDelete", "writes"),
        ("dynamodb.batchWriteItem", "writes"),
        ("dynamodb.transactWriteItems", "writes"),
        ("redis.hmset", "writes"),
        ("redis.setnx", "writes"),
        ("redis.psetex", "writes"),
        ("redis.msetnx", "writes"),
        ("dynamodb.batchGetItem", "reads"),
        ("dynamodb.transactGetItems", "reads"),
        ("collection.findOneAndCount", "reads"),
        ("UserRepository.findFirstByOrderByCreatedAtAsc", "reads"),
        ("OrderRepo.findByOrderIdAndStoreId", "reads"),
        ("UserRepo.findByIdAndDelFlag", "reads"),
        ("BookRepo.findByTitleAndPublishDate", "reads"),
        ("mapper.batchSelectByStoreIds", "reads"),
        ("stmt.executeQuery", "reads"),
        ("cmd.ExecuteReader", "reads"),
        ("cmd.ExecuteScalar", "reads"),
        ("cursor.execute", "reads"),
        ("session.execute", "reads"),
        ("stmt.execute", "reads"),
        ("db.ExecQuery", "reads"),
        ("UserRepo.getOrDefault", "reads"),
        ("UserRepo.get_or_none", "reads"),
        ("db.Exec", "writes"),
        ("stmt.executeUpdate", "writes"),
        ("stmt.executeBatch", "writes"),
        ("stmt.executeLargeUpdate", "writes"),
        ("cmd.ExecuteNonQuery", "writes"),
        ("cursor.executemany", "writes"),
        ("conn.executescript", "writes"),
        ("ValueOperations.getAndDelete", "writes"),
        ("ValueOperations.getAndSet", "writes"),
        ("cache.getAndPut", "writes"),
        ("Model.objects.get_or_create", "writes"),
        ("rdb.HSet", "writes"),
        ("rdb.LPush", "writes"),
        ("rdb.SAdd", "writes"),
        ("rdb.MSet", "writes"),
        ("rdb.GetSet", "writes"),
        ("rdb.HIncrBy", "writes"),
        ("repository.softDelete", "writes"),
        ("repository.softRemove", "writes"),
        ("ValueOperations.multiSet", "writes"),
        ("client.multiDelete", "writes"),
        ("client.multiGet", "reads"),
    ],
)
def test_write_verb_tokenization_edge_kinds(token: str, expected: str) -> None:
    assert edge_kind_for_token(token, boundary_kind="sql") == expected
    sql_rule = next(
        r for r in _BUILTIN_RULES if r.kind == "data_store" and r.boundary_kind == "sql"
    )
    assert edge_kind_for_boundary_rule(token, sql_rule) == expected


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        ("findCreatedRecords", False),
        ("getInsertedRows", False),
        ("selectUpdatedItems", False),
        ("queryDeletedUsers", False),
        ("fetchSavedState", False),
        ("loadStoredConfig", False),
        ("readCommittedLog", False),
        ("listCreatedOrders", False),
        ("countDeletedItems", False),
        ("existsUpdatedFlag", False),
        ("searchAddedEntries", False),
        ("db.Exec", True),
        ("db.ExecContext", True),
        ("stmt.execute", False),
        ("stmt.executeQuery", False),
        ("cmd.ExecuteReader", False),
        ("cmd.ExecuteScalar", False),
        ("cursor.execute", False),
        ("session.execute", False),
        ("db.ExecQuery", False),
        ("stmt.executeUpdate", True),
        ("stmt.executeBatch", True),
        ("stmt.executeLargeUpdate", True),
        ("cmd.ExecuteNonQuery", True),
        ("cursor.executemany", True),
        ("conn.executescript", True),
        ("redis.setex", True),
        ("redis.hset", True),
        ("redis.hmset", True),
        ("redis.setnx", True),
        ("redis.psetex", True),
        ("redis.mset", True),
        ("redis.msetnx", True),
        ("redis.del", True),
        ("redis.lpush", True),
        ("redis.rpush", True),
        ("redis.sadd", True),
        ("redis.zadd", True),
        ("JdbcTemplate.batchUpdate", True),
        ("collection.bulkWrite", True),
        ("collection.findOneAndUpdate", True),
        ("collection.findAndModify", True),
        ("dynamodb.batchWriteItem", True),
        ("dynamodb.transactWriteItems", True),
        ("dynamodb.batchGetItem", False),
        ("dynamodb.transactGetItems", False),
        ("collection.findOneAndCount", False),
        ("findOneAndGet", False),
        ("OrderRepo.findByOrderIdAndStoreId", False),
        ("UserRepo.findByIdAndDelFlag", False),
        ("BookRepo.findByTitleAndPublishDate", False),
        ("mapper.batchSelectByStoreIds", False),
        ("UserRepo.getOrDefault", False),
        ("UserRepo.get_or_none", False),
        ("ValueOperations.getAndDelete", True),
        ("ValueOperations.getAndSet", True),
        ("cache.getAndPut", True),
        ("Model.objects.get_or_create", True),
        ("redis.getset", True),
        ("redis.getdel", True),
        ("redis.hdel", True),
        ("redis.srem", True),
        ("redis.zrem", True),
        ("redis.lrem", True),
        ("redis.lpop", True),
        ("redis.rpop", True),
        ("redis.incr", True),
        ("redis.incrby", True),
        ("redis.hincrby", True),
        ("redis.expire", True),
        ("redis.append", True),
        ("redis.rename", True),
        ("rdb.HSet", True),
        ("rdb.LPush", True),
        ("rdb.SAdd", True),
        ("rdb.MSet", True),
        ("rdb.GetSet", True),
        ("rdb.HIncrBy", True),
        ("repository.softDelete", True),
        ("repository.softRemove", True),
        ("ValueOperations.multiSet", True),
        ("client.multiDelete", True),
        ("client.multiGet", False),
    ],
)
def test_is_write_verb_name_boundaries(token: str, expected: bool) -> None:
    assert is_write_verb_name(token) is expected


@pytest.mark.parametrize(
    "token",
    [
        "redis.hmset",
        "redis.setnx",
        "redis.psetex",
        "redis.msetnx",
        "redis.getset",
        "redis.getdel",
        "redis.hdel",
        "redis.srem",
        "redis.zrem",
        "redis.lrem",
        "redis.lpop",
        "redis.rpop",
        "redis.incr",
        "redis.incrby",
        "redis.hincrby",
        "redis.expire",
        "redis.append",
        "redis.rename",
    ],
)
def test_redis_mutating_commands_classified_as_writes(token: str) -> None:
    redis_rule = _RULES_BY_ID["builtin:redis"]
    assert edge_kind_for_token(token, boundary_kind="cache") == "writes"
    assert edge_kind_for_boundary_rule(token, redis_rule) == "writes"


def test_go_redis_camelcase_hset_is_a_write() -> None:
    token = "github.com/redis/go-redis/v9.Client.HSet"
    assert edge_kind_for_token(token, boundary_kind="cache") == "writes"
    assert edge_kind_for_boundary_rule(token, _RULES_BY_ID["builtin:redis"]) == "writes"


@pytest.mark.parametrize(
    "token",
    [
        "r.zincrby",
        "r.hsetnx",
        "r.unlink",
        "r.xadd",
        "r.lset",
        "r.ltrim",
        "r.spop",
        "r.smove",
        "r.rpoplpush",
        "r.lmove",
        "r.blpop",
        "r.brpop",
        "r.pexpire",
        "r.expireat",
        "r.flushdb",
        "r.flushall",
        "r.pfadd",
        "r.zpopmin",
        "r.zremrangebyscore",
        "r.lpushx",
        "r.rpushx",
        "r.linsert",
        "r.hincrbyfloat",
        "rdb.HSetNX",
        "rdb.ZIncrBy",
        "rdb.LSet",
        "rdb.LTrim",
        "rdb.SPop",
        "rdb.XAdd",
        "rdb.PExpire",
        "rdb.Unlink",
    ],
)
def test_additional_redis_mutating_commands_classified_as_writes(token: str) -> None:
    redis_rule = _RULES_BY_ID["builtin:redis"]
    assert edge_kind_for_token(token, boundary_kind="cache") == "writes"
    assert edge_kind_for_boundary_rule(token, redis_rule) == "writes"
