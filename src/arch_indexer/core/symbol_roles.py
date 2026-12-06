"""Deterministic, language-general SymbolRole classifier."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from enum import StrEnum
from typing import Any


class SymbolRole(StrEnum):
    CONTROLLER = "controller"
    SERVICE = "service"
    REPOSITORY = "repository"
    HTTP_CLIENT = "http_client"
    DTO_RECORD = "dto_record"
    ENTITY = "entity"
    EXCEPTION = "exception"
    CONFIG = "config"
    OTHER = "other"


NOISE_SIGNAL_ROLES: frozenset[SymbolRole] = frozenset({SymbolRole.DTO_RECORD, SymbolRole.EXCEPTION})
_CONTAINER_KINDS = frozenset({"class", "record", "interface", "struct", "type", "enum"})
_MEMBER_KINDS = frozenset({"method", "constructor", "field", "property"})
_INHERIT_REL_KINDS = frozenset({"extends", "implements", "inherits"})
_DTO_A = ("DTO", "Dto", "Request", "Response", "Payload")
_DTO_SUFFIXES = (*_DTO_A, "Params", "Props", "Options", "Input", "Output", "Record")
_CTOR_EXACT = frozenset({"__init__", "__new__", "<init>", "constructor"})
_ACCESSOR_EXACT = frozenset(
    {"builder", "build", "equals", "hashcode", "tostring", "canequal"}
) | frozenset({"__repr__", "__str__", "__eq__", "__hash__"})
_ACCESSOR_EVIDENCE = frozenset({"builder", "build"})
_ACCESSOR_PREFIX_RE = re.compile(r"^(?:get|set|is|with)[A-Z]")
_RECORD_SIG_RE = re.compile(
    r"^(?:(?:public|protected|private|static|final|sealed|non-sealed)\s+)*record\s+[A-Z]\w*\s*(?:<[^>]+>)?\s*\("
)
_GO_PTR_RECEIVER_RE = re.compile(r"\(\*([^)]+)\)")
_CTRL_DECS = frozenset({"RestController", "Controller", "RestControllerAdvice", "ControllerAdvice"})
_CFG_DECS = frozenset({"Configuration", "ConfigurationProperties"})
_DECORATOR_RULES: tuple[tuple[frozenset[str], SymbolRole, str], ...] = (
    (frozenset({"Entity", "Table", "Document"}), SymbolRole.ENTITY, "entity decorator"),
    (_CTRL_DECS, SymbolRole.CONTROLLER, "controller decorator"),
    (frozenset({"Repository"}), SymbolRole.REPOSITORY, "repository decorator"),
    (frozenset({"FeignClient", "HttpExchange"}), SymbolRole.HTTP_CLIENT, "http_client decorator"),
    (_CFG_DECS, SymbolRole.CONFIG, "config decorator"),
    (frozenset({"dataclass", "Data", "Value", "Builder"}), SymbolRole.DTO_RECORD, "dto decorator"),
    (frozenset({"Service"}), SymbolRole.SERVICE, "service decorator"),
)
_BASE_SUFFIX_RULES: tuple[tuple[tuple[str, ...], SymbolRole], ...] = (
    (("Repository",), SymbolRole.REPOSITORY),
    (("HttpClient", "ApiClient", "FeignClient", "RestClient", "WebClient"), SymbolRole.HTTP_CLIENT),
    (("BaseSettings",), SymbolRole.CONFIG),
    (("BaseModel",), SymbolRole.DTO_RECORD),
)


def _parse_decorators(sym: Mapping[str, Any]) -> set[str]:
    raw = sym.get("decorators")
    if raw is None and isinstance(sym.get("decorators_json"), str):
        try:
            raw = json.loads(sym["decorators_json"])
        except ValueError:
            raw = []
    if not isinstance(raw, (list, tuple)):
        return set()
    out: set[str] = set()
    for item in raw:
        name = str(item).strip().lstrip("@").split("(", 1)[0].strip()
        if name:
            out.add(name)
            if "." in name:
                out.add(name.rsplit(".", 1)[-1])
    return out


def _short_name(sym: Mapping[str, Any]) -> str:
    return (
        str(sym.get("name") or "").strip()
        or str(sym.get("fqname") or "").strip().rsplit("#", 1)[-1].rsplit(".", 1)[-1]
    )  # noqa: E501


def _find_container(fqname: str, container_fqnames: set[str]) -> str | None:
    if "#" in fqname and (cand := fqname.rsplit("#", 1)[0]) in container_fqnames:
        return cand
    for probe in (fqname, _GO_PTR_RECEIVER_RE.sub(r"\1", fqname)):
        if "." in probe and (cand := probe.rsplit(".", 1)[0]) in container_fqnames:
            return cand
    return None


def _is_accessor_member(name: str) -> bool:
    return name.lower() in _ACCESSOR_EVIDENCE or bool(_ACCESSOR_PREFIX_RE.match(name))


def _is_boilerplate_member(name: str, container_short: str) -> bool:
    lowered = name.lower()
    return (
        name == container_short
        or lowered in _CTOR_EXACT
        or lowered in _ACCESSOR_EXACT
        or bool(_ACCESSOR_PREFIX_RE.match(name))
    )


def _classify_direct(
    sym: Mapping[str, Any],
    bases: Sequence[str],
    http_targets: set[str],
    all_acc: bool = False,
    allow_svc: bool = True,
) -> tuple[SymbolRole, str] | None:
    fqname, name = str(sym.get("fqname") or ""), _short_name(sym)
    kind, decs = str(sym.get("kind") or "").lower(), _parse_decorators(sym)
    is_container = kind in _CONTAINER_KINDS
    base_pairs = []
    for b in bases:
        c = b.strip().split("<", 1)[0].split("[", 1)[0].strip()
        base_pairs.append((c, c.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("/", 1)[-1]))
    for full, short in base_pairs:
        if short in {"Throwable", "BaseException"} or short.endswith(("Exception", "Error")):
            return SymbolRole.EXCEPTION, f"inherits {full}"
    if is_container and name.endswith(("Exception", "Error")):
        return SymbolRole.EXCEPTION, f"exception/error name {name}"
    for full, short in base_pairs:
        if short == "DeclarativeBase" or full == "Base" or full.endswith((".Base", "models.Model")):
            return SymbolRole.ENTITY, f"inherits {full}"
    if fqname in http_targets:
        return SymbolRole.CONTROLLER, "bound to http entrypoint"
    for dec_set, role, reason in _DECORATOR_RULES:
        if decs & dec_set:
            return role, reason
    for full, short in base_pairs:
        for suffixes, role in _BASE_SUFFIX_RULES:
            if short.endswith(suffixes):
                return role, f"inherits {full}"
    if kind == "record":
        return SymbolRole.DTO_RECORD, "record kind"
    for full, _ in base_pairs:
        if full.replace("/", ".").rstrip("#") == "java.lang.Record":
            return SymbolRole.DTO_RECORD, f"inherits {full}"
    if is_container and any(
        isinstance(val, str) and _RECORD_SIG_RE.match(val.strip())
        for val in (sym.get("signature"), sym.get("docstring"))
    ):
        return SymbolRole.DTO_RECORD, "record signature"
    if kind in {"interface", "type"} and name.endswith(_DTO_SUFFIXES):
        return SymbolRole.DTO_RECORD, f"dto {kind} {name}"
    if is_container:
        for suffixes, role in (
            (("HttpClient", "ApiClient", "FeignClient"), SymbolRole.HTTP_CLIENT),
            (("Config", "Configuration", "Settings"), SymbolRole.CONFIG),
            (("Service", "ServiceImpl", "UseCase", "Interactor"), SymbolRole.SERVICE),
        ):
            if name.endswith(suffixes):
                return role, f"{role.value} name {name}"
    if allow_svc:
        fp = "/" + str(sym.get("file_path") or "").replace("\\", "/").lower().strip("/")
        fq = "." + fqname.lower().lstrip(".")
        if "/service/" in fp or "/services/" in fp or ".service." in fq or ".services." in fq:
            return SymbolRole.SERVICE, "service layer"
    if all_acc:
        return SymbolRole.DTO_RECORD, "pure accessor/builder class"
    return None


def classify_symbol_roles(
    symbols: Sequence[Mapping[str, Any]],
    symbol_relations: Sequence[Mapping[str, Any]],
    *,
    entrypoints: Sequence[Mapping[str, Any]] = (),
) -> dict[str, tuple[SymbolRole, str]]:
    """Return {fqname: (SymbolRole, reason)} deterministically from decorators,
    inheritance/implements relations, entrypoint bindings, and standard naming/kind."""
    bases_by_source: dict[str, list[str]] = {}
    for rel in symbol_relations:
        if str(rel.get("kind") or "").lower() in _INHERIT_REL_KINDS:
            src, tgt = str(rel.get("source_fqname") or ""), str(rel.get("target_fqname") or "")
            if src and tgt:
                bases_by_source.setdefault(src, []).append(tgt)
    http_targets = {
        str(ep["symbol_fqname"])
        for ep in entrypoints
        if str(ep.get("kind") or "").lower() == "http" and ep.get("symbol_fqname")
    }
    container_syms = {
        str(s["fqname"]): s
        for s in symbols
        if s.get("fqname") and str(s.get("kind") or "").lower() in _CONTAINER_KINDS
    }
    containers = set(container_syms)
    methods_by_container: dict[str, list[str]] = {}
    for s in symbols:
        fq, k = str(s.get("fqname") or ""), str(s.get("kind") or "").lower()
        if fq and k in {"method", "constructor"} and (c_fq := _find_container(fq, containers)):
            methods_by_container.setdefault(c_fq, []).append(_short_name(s))
    results: dict[str, tuple[SymbolRole, str]] = {}
    for s in symbols:
        fq = str(s.get("fqname") or "")
        if fq and fq in containers:
            m_names = methods_by_container.get(fq, [])
            short = _short_name(s)
            all_acc = (
                str(s.get("kind") or "").lower() == "class"
                and bool(m_names)
                and all(_is_boilerplate_member(m, short) for m in m_names)
                and any(_is_accessor_member(m) for m in m_names)
            )
            results[fq] = _classify_direct(
                s, bases_by_source.get(fq, ()), http_targets, all_acc, True
            ) or (SymbolRole.OTHER, "default")
    for fq, s in container_syms.items():
        if results[fq][0] != SymbolRole.OTHER and results[fq][1] != "service layer":
            continue
        c_fq = _find_container(fq, containers)
        if c_fq is not None and (c_role := results[c_fq][0]) in {
            SymbolRole.DTO_RECORD,
            SymbolRole.ENTITY,
        }:
            parent_short = _short_name(container_syms[c_fq])
            if _short_name(s) in {"Builder", f"{parent_short}Builder"}:
                results[fq] = (
                    SymbolRole.DTO_RECORD,
                    f"builder for {c_role.value} container {c_fq}",
                )
    for s in symbols:
        fq = str(s.get("fqname") or "")
        if not fq or fq in results:
            continue
        c_fq = _find_container(fq, containers)
        is_member = c_fq is not None or str(s.get("kind") or "").lower() in _MEMBER_KINDS
        direct = _classify_direct(
            s, bases_by_source.get(fq, ()), http_targets, False, not is_member
        )
        if direct is not None:
            results[fq] = direct
        elif c_fq is not None and (c_role := results[c_fq][0]) != SymbolRole.OTHER:
            results[fq] = (c_role, f"inherited from {c_role.value} container {c_fq}")
        else:
            results[fq] = (SymbolRole.OTHER, "default")
    return results
