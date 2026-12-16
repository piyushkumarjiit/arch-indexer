"""Manifest-vs-route framework coverage diagnostics (PR-W2-7).

Detects declared web frameworks in package manifests and compares them against
extracted HTTP entrypoints per indexing unit, emitting machine-readable
``coverage_diagnostics`` records for ``graph.json`` and downstream tooling.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from arch_indexer.core.plugin_types import ecosystem_for_language

_IGNORE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "vendor",
        "target",
        "dist",
        "build",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "testdata",
        "fixtures",
    }
)

_ROUTE_FILE_KEYWORDS = frozenset(
    {
        "route",
        "routes",
        "router",
        "routing",
        "api",
        "view",
        "views",
        "controller",
        "controllers",
        "handler",
        "handlers",
        "endpoint",
        "endpoints",
        "server",
        "app",
        "main",
        "urls",
        "web",
        "http",
        "rest",
        "resource",
        "resources",
    }
)

_ROUTE_DIR_KEYWORDS = frozenset(
    {
        "route",
        "routes",
        "router",
        "routers",
        "api",
        "view",
        "views",
        "controller",
        "controllers",
        "handler",
        "handlers",
        "endpoint",
        "endpoints",
        "rest",
        "resource",
        "resources",
    }
)


def _build_catalog() -> dict[str, dict[str, tuple[str, bool]]]:
    specs: dict[str, tuple[str, str]] = {
        "pypi": (
            "fastapi flask django djangorestframework starlette",
            "litestar falcon sanic quart tornado aiohttp bottle pyramid robyn blacksheep "
            "connexion chalice hug cherrypy masonite",
        ),
        "npm": (
            "express fastify @nestjs/core=nestjs @nestjs/common=nestjs next=nextjs",
            "koa @koa/router=koa hono @hapi/hapi=hapi hapi restify polka elysia "
            "@adonisjs/core=adonisjs sails @remix-run/node=remix @sveltejs/kit=sveltekit "
            "nuxt @trpc/server=trpc @feathersjs/feathers=feathers @loopback/rest=loopback "
            "nitropack=nitro nitro hyper-express",
        ),
        "go": (
            "github.com/gin-gonic/gin=gin github.com/labstack/echo=echo "
            "github.com/go-chi/chi=chi github.com/gorilla/mux=gorilla-mux",
            "github.com/gofiber/fiber=fiber github.com/beego/beego=beego "
            "github.com/revel/revel=revel github.com/kataras/iris=iris "
            "github.com/julienschmidt/httprouter=httprouter github.com/valyala/fasthttp=fasthttp "
            "github.com/danielgtaylor/huma=huma github.com/ogen-go/ogen=ogen "
            "connectrpc.com/connect=connect google.golang.org/grpc=grpc",
        ),
        "maven": (
            "spring-boot-starter-web=spring-web spring-boot-starter-webflux=spring-webflux "
            "spring-webmvc=spring-web spring-web jakarta.ws.rs-api=jaxrs "
            "javax.ws.rs-api=jaxrs jersey-server=jersey spring-boot-starter-jersey=jersey",
            "quarkus-rest=quarkus quarkus-resteasy=quarkus quarkus-resteasy-reactive=quarkus "
            "micronaut-http-server=micronaut micronaut-http-server-netty=micronaut javalin "
            "ktor-server-core=ktor ktor-server-netty=ktor vertx-web spark-core=sparkjava "
            "dropwizard-core=dropwizard",
        ),
        "cargo": (
            "axum actix-web",
            "rocket poem warp tide tonic salvo gotham ntex loco-rs=loco",
        ),
    }
    catalog: dict[str, dict[str, tuple[str, bool]]] = {}
    for eco, (sup_str, unsup_str) in specs.items():
        entries: dict[str, tuple[str, bool]] = {}
        for supported, raw in ((True, sup_str), (False, unsup_str)):
            for token in raw.split():
                pkg, _, fw = token.partition("=")
                entries[pkg] = (fw or pkg, supported)
        catalog[eco] = entries
    return catalog


_FRAMEWORK_CATALOG = _build_catalog()

_PEP503_RE = re.compile(r"[-_.]+")
_PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)")
_REQ_DEV_RE = re.compile(r"(?:^|[-_])(dev|test|lint|docs?)(?:[-_.]|$)", re.IGNORECASE)
_POM_ARTIFACT_RE = re.compile(r"<artifactId>\s*([^<\s]+)\s*</artifactId>")
_GRADLE_DEP_RE = re.compile(
    r"""^\s*(?:implementation|api|compileOnly|runtimeOnly)\b[^#\n]*["']([^"']+)["']"""
)


@dataclass(frozen=True)
class _ManifestHit:
    ecosystem: str
    dir_prefix: str
    framework: str
    supported: bool
    file: str
    line: int


def _norm_pypi(name: str) -> str:
    return _PEP503_RE.sub("-", name.strip()).lower()


def _find_line(
    lines: list[str], needle: str, *, start_idx: int = 0, normalize: bool = False
) -> int:
    target = _norm_pypi(needle) if normalize else needle.lower()
    for idx in range(start_idx, len(lines)):
        hay = _norm_pypi(lines[idx]) if normalize else lines[idx].lower()
        if target in hay:
            return idx + 1
    for idx, line in enumerate(lines):
        hay = _norm_pypi(line) if normalize else line.lower()
        if target in hay:
            return idx + 1
    return 1


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _parse_pyproject(rel: str, dir_prefix: str, text: str) -> list[_ManifestHit]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    lines = text.splitlines()
    catalog = _FRAMEWORK_CATALOG["pypi"]
    hits: list[_ManifestHit] = []
    deps: list[tuple[str, int]] = []

    project_deps = (data.get("project") or {}).get("dependencies")
    if isinstance(project_deps, list):
        start = next((i for i, ln in enumerate(lines) if "dependencies" in ln), 0)
        for item in project_deps:
            if isinstance(item, str) and (m := _PEP508_NAME_RE.match(item)):
                deps.append((m.group(1), start))

    poetry_deps = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies")
    if isinstance(poetry_deps, dict):
        start = next((i for i, ln in enumerate(lines) if "tool.poetry.dependencies" in ln), 0)
        for pkg in poetry_deps:
            if isinstance(pkg, str) and pkg.lower() != "python":
                deps.append((pkg, start))

    for pkg, start in deps:
        norm = _norm_pypi(pkg)
        if norm in catalog:
            fw, supported = catalog[norm]
            hits.append(
                _ManifestHit(
                    ecosystem="pypi",
                    dir_prefix=dir_prefix,
                    framework=fw,
                    supported=supported,
                    file=rel,
                    line=_find_line(lines, norm, start_idx=start, normalize=True),
                )
            )
    return hits


def _parse_requirements(rel: str, dir_prefix: str, text: str) -> list[_ManifestHit]:
    catalog = _FRAMEWORK_CATALOG["pypi"]
    hits: list[_ManifestHit] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        if m := _PEP508_NAME_RE.match(line):
            norm = _norm_pypi(m.group(1))
            if norm in catalog:
                fw, supported = catalog[norm]
                hits.append(_ManifestHit("pypi", dir_prefix, fw, supported, rel, lineno))
    return hits


def _parse_package_json(rel: str, dir_prefix: str, text: str) -> list[_ManifestHit]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    lines = text.splitlines()
    catalog = _FRAMEWORK_CATALOG["npm"]
    hits: list[_ManifestHit] = []
    for section in ("dependencies", "peerDependencies"):
        sec_map = data.get(section)
        if not isinstance(sec_map, dict):
            continue
        start = next((i for i, ln in enumerate(lines) if f'"{section}"' in ln), 0)
        for pkg in sec_map:
            if pkg in catalog:
                fw, supported = catalog[pkg]
                hits.append(
                    _ManifestHit(
                        "npm",
                        dir_prefix,
                        fw,
                        supported,
                        rel,
                        _find_line(lines, f'"{pkg}"', start_idx=start),
                    )
                )
    return hits


def _parse_go_mod(rel: str, dir_prefix: str, text: str) -> list[_ManifestHit]:
    catalog = _FRAMEWORK_CATALOG["go"]
    hits: list[_ManifestHit] = []
    in_require = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if "// indirect" in raw:
            continue
        stripped = raw.split("//", 1)[0].strip()
        if stripped.startswith("require ("):
            in_require = True
            continue
        if in_require and stripped == ")":
            in_require = False
            continue
        if stripped.startswith("require "):
            stripped = stripped[len("require ") :].strip()
        elif not in_require:
            continue
        parts = stripped.split()
        if not parts:
            continue
        mod = parts[0]
        for key, (fw, supported) in catalog.items():
            if mod == key or mod.startswith(key + "/"):
                hits.append(_ManifestHit("go", dir_prefix, fw, supported, rel, lineno))
                break
    return hits


def _parse_cargo_toml(rel: str, dir_prefix: str, text: str) -> list[_ManifestHit]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    lines = text.splitlines()
    catalog = _FRAMEWORK_CATALOG["cargo"]
    hits: list[_ManifestHit] = []
    dep_maps: list[tuple[dict[str, Any], int]] = []
    if isinstance(data.get("dependencies"), dict):
        start = next((i for i, ln in enumerate(lines) if ln.strip() == "[dependencies]"), 0)
        dep_maps.append((data["dependencies"], start))
    ws_deps = (data.get("workspace") or {}).get("dependencies")
    if isinstance(ws_deps, dict):
        start = next(
            (i for i, ln in enumerate(lines) if ln.strip() == "[workspace.dependencies]"), 0
        )
        dep_maps.append((ws_deps, start))
    for dep_map, start in dep_maps:
        for pkg in dep_map:
            if pkg in catalog:
                fw, supported = catalog[pkg]
                hits.append(
                    _ManifestHit(
                        "cargo",
                        dir_prefix,
                        fw,
                        supported,
                        rel,
                        _find_line(lines, pkg, start_idx=start),
                    )
                )
    return hits


def _parse_pom_xml(rel: str, dir_prefix: str, text: str) -> list[_ManifestHit]:
    catalog = _FRAMEWORK_CATALOG["maven"]
    hits: list[_ManifestHit] = []
    lines = text.splitlines()
    in_dep = False
    block_lines: list[tuple[int, str]] = []
    for lineno, raw in enumerate(lines, start=1):
        if "<dependency>" in raw:
            in_dep = True
            block_lines = [(lineno, raw)]
        elif in_dep:
            block_lines.append((lineno, raw))
            if "</dependency>" in raw:
                in_dep = False
                block_text = "\n".join(txt for _, txt in block_lines)
                if "<scope>test</scope>" not in block_text:
                    for b_line, b_txt in block_lines:
                        if m := _POM_ARTIFACT_RE.search(b_txt):
                            art = m.group(1)
                            if art in catalog:
                                fw, supported = catalog[art]
                                hits.append(
                                    _ManifestHit("maven", dir_prefix, fw, supported, rel, b_line)
                                )
    return hits


def _parse_gradle(rel: str, dir_prefix: str, text: str) -> list[_ManifestHit]:
    catalog = _FRAMEWORK_CATALOG["maven"]
    hits: list[_ManifestHit] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if m := _GRADLE_DEP_RE.match(raw):
            coord = m.group(1)
            parts = coord.split(":")
            art = parts[1] if len(parts) >= 2 else parts[0]
            if art in catalog:
                fw, supported = catalog[art]
                hits.append(_ManifestHit("maven", dir_prefix, fw, supported, rel, lineno))
    return hits


def _scan_manifests(repo_root: Path) -> list[_ManifestHit]:
    if not repo_root.is_dir():
        return []
    hits: list[_ManifestHit] = []
    for root, dirs, files in os.walk(repo_root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _IGNORE_DIRS and not d.startswith("."))
        rel_dir = Path(root).relative_to(repo_root).as_posix()
        dir_prefix = "" if rel_dir == "." else rel_dir
        for fname in sorted(files):
            rel = fname if not dir_prefix else f"{dir_prefix}/{fname}"
            fpath = Path(root) / fname
            if fname == "pyproject.toml" and (text := _read_text(fpath)) is not None:
                hits.extend(_parse_pyproject(rel, dir_prefix, text))
            elif (
                fname.startswith("requirements")
                and fname.endswith(".txt")
                and not _REQ_DEV_RE.search(fname)
                and (text := _read_text(fpath)) is not None
            ):
                hits.extend(_parse_requirements(rel, dir_prefix, text))
            elif fname == "package.json" and (text := _read_text(fpath)) is not None:
                hits.extend(_parse_package_json(rel, dir_prefix, text))
            elif fname == "go.mod" and (text := _read_text(fpath)) is not None:
                hits.extend(_parse_go_mod(rel, dir_prefix, text))
            elif fname == "Cargo.toml" and (text := _read_text(fpath)) is not None:
                hits.extend(_parse_cargo_toml(rel, dir_prefix, text))
            elif fname == "pom.xml" and (text := _read_text(fpath)) is not None:
                hits.extend(_parse_pom_xml(rel, dir_prefix, text))
            elif (
                fname in ("build.gradle", "build.gradle.kts")
                and (text := _read_text(fpath)) is not None
            ):
                hits.extend(_parse_gradle(rel, dir_prefix, text))
    return hits


def _candidate_route_files(unit_files: list[str]) -> list[str]:
    matched: list[str] = []
    for p in unit_files:
        path_obj = Path(p)
        stem_tokens = re.split(r"[._-]+", path_obj.stem.lower())
        dir_tokens = re.split(r"[/._-]+", path_obj.parent.as_posix().lower())
        if any(t in _ROUTE_FILE_KEYWORDS for t in stem_tokens if t) or any(
            t in _ROUTE_DIR_KEYWORDS for t in dir_tokens if t
        ):
            matched.append(p)
    if matched:
        return sorted(matched)[:20]
    return sorted(unit_files)[:15]


def detect_framework_coverage(
    repo_root: Path,
    file_rows: Iterable[Mapping[str, Any]],
    entrypoint_rows: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Compare manifest-declared web frameworks against extracted HTTP routes per unit."""
    unit_files: dict[str, list[str]] = {}
    unit_ecosystem: dict[str, str] = {}
    file_to_unit: dict[str, str] = {}

    for row in file_rows:
        path = str(row.get("path") or "")
        if not path:
            continue
        lang = str(row.get("language") or "")
        eco = str(row.get("ecosystem") or ecosystem_for_language(lang) or "")
        uid = str(row.get("unit_id") or f"{lang or 'repo'}:root")
        unit_files.setdefault(uid, []).append(path)
        if eco and uid not in unit_ecosystem:
            unit_ecosystem[uid] = eco
        file_to_unit[path] = uid

    if not unit_files:
        return []

    http_routes_by_unit: dict[str, int] = {}
    for ep in entrypoint_rows:
        if str(ep.get("kind") or "").lower() != "http":
            continue
        uid = file_to_unit.get(str(ep.get("file_path") or ""))
        if uid:
            http_routes_by_unit[uid] = http_routes_by_unit.get(uid, 0) + 1

    manifest_hits = _scan_manifests(repo_root)
    if not manifest_hits:
        return []

    diagnostics: list[dict[str, Any]] = []
    for uid in sorted(unit_files):
        if http_routes_by_unit.get(uid, 0) > 0:
            continue
        eco = unit_ecosystem.get(uid, "")
        files = unit_files[uid]
        matching = [
            h
            for h in manifest_hits
            if h.ecosystem == eco
            and (not h.dir_prefix or any(p.startswith(h.dir_prefix + "/") for p in files))
        ]
        if not matching:
            continue
        max_depth = max(len(h.dir_prefix) for h in matching)
        closest = [h for h in matching if len(h.dir_prefix) == max_depth]
        seen_fw: set[str] = set()
        candidates = _candidate_route_files(files)
        for hit in sorted(closest, key=lambda h: (h.framework, h.file, h.line)):
            if hit.framework in seen_fw:
                continue
            seen_fw.add(hit.framework)
            reason = "framework_detected_no_routes" if hit.supported else "unsupported_framework"
            diagnostics.append(
                {
                    "unit_id": uid,
                    "reason": reason,
                    "framework": hit.framework,
                    "manifest_evidence": {"file": hit.file, "line": hit.line},
                    "candidate_route_files": candidates,
                }
            )
    return diagnostics
