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


@dataclass(frozen=True)
class BuiltinFrameworkSpec:
    """Metadata for a plugin-native or IDL-backed supported framework."""

    framework: str
    language: str
    source_kind: str  # "plugin" | "idl"
    kind: str  # "http" | "event" | "job"
    auth_extraction: bool
    manifest_packages: tuple[str, ...] = ()
    ecosystem: str | None = None


_BUILTIN_FRAMEWORK_SPECS: tuple[BuiltinFrameworkSpec, ...] = (
    # Python (python_plugin.py)
    BuiltinFrameworkSpec("fastapi", "python", "plugin", "http", True, ("fastapi",), "pypi"),
    BuiltinFrameworkSpec("flask", "python", "plugin", "http", True, ("flask",), "pypi"),
    BuiltinFrameworkSpec(
        "django", "python", "plugin", "http", True, ("django", "djangorestframework"), "pypi"
    ),
    BuiltinFrameworkSpec("starlette", "python", "plugin", "http", True, ("starlette",), "pypi"),
    # TypeScript / JS (typescript_plugin.py)
    BuiltinFrameworkSpec("express", "typescript", "plugin", "http", False, ("express",), "npm"),
    BuiltinFrameworkSpec("fastify", "typescript", "plugin", "http", False, ("fastify",), "npm"),
    BuiltinFrameworkSpec(
        "nestjs",
        "typescript",
        "plugin",
        "http",
        True,
        ("@nestjs/core", "@nestjs/common"),
        "npm",
    ),
    BuiltinFrameworkSpec("nextjs", "typescript", "plugin", "http", False, ("next",), "npm"),
    # Go (go_plugin.py)
    BuiltinFrameworkSpec("gin", "go", "plugin", "http", True, ("github.com/gin-gonic/gin",), "go"),
    BuiltinFrameworkSpec("echo", "go", "plugin", "http", True, ("github.com/labstack/echo",), "go"),
    BuiltinFrameworkSpec("chi", "go", "plugin", "http", True, ("github.com/go-chi/chi",), "go"),
    BuiltinFrameworkSpec(
        "gorilla-mux", "go", "plugin", "http", True, ("github.com/gorilla/mux",), "go"
    ),
    BuiltinFrameworkSpec("net/http", "go", "plugin", "http", False, (), "go"),
    BuiltinFrameworkSpec(
        "pocketbase",
        "go",
        "plugin",
        "http",
        True,
        ("github.com/pocketbase/pocketbase", "ganigeorgiev.com/pocketbase/pocketbase"),
        "go",
    ),
    # Java (java_plugin.py)
    BuiltinFrameworkSpec(
        "spring-web",
        "java",
        "plugin",
        "http",
        True,
        ("spring-boot-starter-web", "spring-boot-starter-webmvc", "spring-webmvc", "spring-web"),
        "maven",
    ),
    BuiltinFrameworkSpec(
        "spring-webflux",
        "java",
        "plugin",
        "http",
        True,
        ("spring-boot-starter-webflux",),
        "maven",
    ),
    BuiltinFrameworkSpec(
        "jaxrs",
        "java",
        "plugin",
        "http",
        True,
        ("jakarta.ws.rs-api", "javax.ws.rs-api"),
        "maven",
    ),
    BuiltinFrameworkSpec(
        "jersey",
        "java",
        "plugin",
        "http",
        True,
        ("jersey-server", "spring-boot-starter-jersey"),
        "maven",
    ),
    BuiltinFrameworkSpec(
        "quarkus",
        "java",
        "plugin",
        "http",
        True,
        ("quarkus-rest", "quarkus-resteasy", "quarkus-resteasy-reactive"),
        "maven",
    ),
    BuiltinFrameworkSpec(
        "vertx-web",
        "java",
        "plugin",
        "http",
        False,
        ("vertx-web",),
        "maven",
    ),
    # Rust (rust_plugin.py)
    BuiltinFrameworkSpec("axum", "rust", "plugin", "http", False, ("axum",), "cargo"),
    BuiltinFrameworkSpec("actix-web", "rust", "plugin", "http", False, ("actix-web",), "cargo"),
    # C# (csharp_plugin.py)
    BuiltinFrameworkSpec(
        "aspnet-core",
        "csharp",
        "plugin",
        "http",
        True,
        (
            "microsoft.net.sdk.web",
            "microsoft.aspnetcore.app",
            "microsoft.aspnetcore.mvc",
            "microsoft.aspnetcore.mvc.core",
            "microsoft.aspnetcore.openapi",
            "swashbuckle.aspnetcore",
        ),
        "nuget",
    ),
    # IDL RouteSources (spec_proto.py, spec_openapi.py)
    BuiltinFrameworkSpec(
        "connect", "protobuf", "idl", "http", False, ("connectrpc.com/connect",), "go"
    ),
    BuiltinFrameworkSpec(
        "grpc", "protobuf", "idl", "http", False, ("google.golang.org/grpc",), "go"
    ),
    BuiltinFrameworkSpec("openapi", "openapi", "idl", "http", False, (), None),
)

_UNSUPPORTED_CATALOG_SPECS: dict[str, str] = {
    "pypi": (
        "falcon sanic quart tornado bottle pyramid robyn blacksheep "
        "connexion chalice hug cherrypy masonite"
    ),
    "npm": (
        "koa @koa/router=koa hono @hapi/hapi=hapi hapi restify polka elysia "
        "@adonisjs/core=adonisjs sails @remix-run/node=remix @sveltejs/kit=sveltekit "
        "nuxt @trpc/server=trpc @feathersjs/feathers=feathers @loopback/rest=loopback "
        "nitropack=nitro nitro hyper-express"
    ),
    "go": (
        "github.com/gofiber/fiber=fiber github.com/beego/beego=beego "
        "github.com/revel/revel=revel github.com/kataras/iris=iris "
        "github.com/julienschmidt/httprouter=httprouter github.com/valyala/fasthttp=fasthttp "
        "github.com/danielgtaylor/huma=huma github.com/ogen-go/ogen=ogen"
    ),
    "maven": (
        "micronaut-http-server=micronaut micronaut-http-server-netty=micronaut javalin "
        "ktor-server-core=ktor ktor-server-netty=ktor spark-core=sparkjava "
        "dropwizard-core=dropwizard"
    ),
    "cargo": "rocket poem warp tide tonic salvo gotham ntex loco-rs=loco",
    "nuget": "carter fastendpoints nancy servicestack",
}


def builtin_framework_specs() -> tuple[BuiltinFrameworkSpec, ...]:
    """Return plugin-native and IDL-backed framework specs."""
    return _BUILTIN_FRAMEWORK_SPECS


_IDL_FRAMEWORKS: frozenset[str] = frozenset(
    spec.framework for spec in _BUILTIN_FRAMEWORK_SPECS if spec.source_kind == "idl"
)


_PEP503_RE = re.compile(r"[-_.]+")


def _norm_pypi(name: str) -> str:
    return _PEP503_RE.sub("-", name.strip()).lower()


def _clean_manifest_pkg(pkg: str, ecosystem: str) -> str:
    cleaned = pkg.strip().strip('"').strip("'").lower()
    if ecosystem == "pypi":
        return _norm_pypi(cleaned)
    return cleaned


def _build_catalog() -> dict[str, dict[str, tuple[str, bool]]]:
    from arch_indexer.core.route_rules import load_builtin_route_packs

    catalog: dict[str, dict[str, tuple[str, bool]]] = {}
    for eco, raw in _UNSUPPORTED_CATALOG_SPECS.items():
        entries: dict[str, tuple[str, bool]] = {}
        for token in raw.split():
            pkg, _, fw = token.partition("=")
            entries[pkg] = (fw or pkg, False)
        catalog[eco] = entries

    supported_fws: set[tuple[str, str]] = set()
    for spec in _BUILTIN_FRAMEWORK_SPECS:
        if not spec.ecosystem:
            continue
        supported_fws.add((spec.ecosystem, spec.framework))
        entries = catalog.setdefault(spec.ecosystem, {})
        for pkg in spec.manifest_packages:
            entries[_clean_manifest_pkg(pkg, spec.ecosystem)] = (spec.framework, True)

    for pack in load_builtin_route_packs():
        if pack.kind != "http":
            continue
        eco = ecosystem_for_language(pack.language)
        if not eco:
            continue
        supported_fws.add((eco, pack.framework))
        entries = catalog.setdefault(eco, {})
        for raw_pkg in pack.manifest_packages:
            pkg = _clean_manifest_pkg(raw_pkg, eco)
            if pkg:
                entries[pkg] = (pack.framework, True)

    for eco, entries in catalog.items():
        for pkg, (fw, sup) in list(entries.items()):
            if not sup and (eco, fw) in supported_fws:
                entries[pkg] = (fw, True)

    return catalog


_FRAMEWORK_CATALOG = _build_catalog()

_PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)")
_REQ_DEV_RE = re.compile(r"(?:^|[-_])(dev|test|lint|docs?)(?:[-_.]|$)", re.IGNORECASE)
_GRADLE_DEP_RE = re.compile(
    r"""^\s*(?:implementation|api|compileOnly|runtimeOnly)\b[^#\n]*?["']([^"']+)["']"""
)
_CSPROJ_SDK_RE = re.compile(r"""<Project\b[^<>]*\bSdk\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_CSPROJ_PKG_RE = re.compile(
    r"""<(?:[\w.-]+:)?PackageReference\b[^<>]*\b(?:Include|Update)\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _ManifestHit:
    ecosystem: str
    dir_prefix: str
    framework: str
    supported: bool
    file: str
    line: int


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


def _read_text(path: Path, max_bytes: int | None = None) -> str | None:
    try:
        if max_bytes is not None and path.stat().st_size > max_bytes:
            return None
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

    project = data.get("project")
    project_deps = project.get("dependencies") if isinstance(project, dict) else None
    if isinstance(project_deps, list):
        start = next((i for i, ln in enumerate(lines) if "dependencies" in ln), 0)
        for item in project_deps:
            if isinstance(item, str) and (m := _PEP508_NAME_RE.match(item)):
                deps.append((m.group(1), start))

    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    poetry_deps = poetry.get("dependencies") if isinstance(poetry, dict) else None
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
    deps = data.get("dependencies")
    if not isinstance(deps, dict):
        return []
    lines = text.splitlines()
    catalog = _FRAMEWORK_CATALOG["cargo"]
    hits: list[_ManifestHit] = []
    start = next((i for i, ln in enumerate(lines) if ln.strip() == "[dependencies]"), 0)
    for pkg in deps:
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


# pom.xml comes from untrusted repositories, so it is never handed to an XML
# parser: a bounded tag scanner extracts the few values we need and DOCTYPE /
# ENTITY declarations are dropped without ever expanding entities.
_POM_MAX_BYTES = 2 * 1024 * 1024
_XML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_XML_DOCTYPE_RE = re.compile(r"<!DOCTYPE(?:[^\[>]*\[.*?\])?[^>]*>", re.DOTALL | re.IGNORECASE)
_XML_TAG_RE = re.compile(r"<(/?)(?:[A-Za-z_][\w.\-]*:)?([A-Za-z_][\w.\-]*)(?:\s[^<>]*?)?(/?)>")
_POM_DEP_PATH = ("dependencies", "dependency")


def _pom_dependencies(text: str) -> list[dict[str, str]]:
    """Return direct ``<project><dependencies><dependency>`` child values."""
    text = _XML_DOCTYPE_RE.sub("", _XML_COMMENT_RE.sub("", text))
    stack: list[str] = []
    text_start = 0
    deps: list[dict[str, str]] = []
    for m in _XML_TAG_RE.finditer(text):
        closing, name, self_closing = m.group(1), m.group(2), m.group(3)
        if closing:
            if name not in stack:
                continue
            if len(stack) == 4 and tuple(stack[1:3]) == _POM_DEP_PATH and stack[3] == name:
                value = text[text_start : m.start()]
                if "<" not in value:
                    deps[-1][name] = value.strip()
            while stack.pop() != name:
                pass
        elif not self_closing:
            stack.append(name)
            text_start = m.end()
            if len(stack) == 3 and tuple(stack[1:]) == _POM_DEP_PATH:
                deps.append({})
    return deps


def _parse_pom_xml(rel: str, dir_prefix: str, text: str) -> list[_ManifestHit]:
    catalog = _FRAMEWORK_CATALOG["maven"]
    lines = text.splitlines()
    hits: list[_ManifestHit] = []
    for dep in _pom_dependencies(text):
        artifact_id = dep.get("artifactId")
        if dep.get("scope", "").lower() == "test" or not artifact_id or artifact_id not in catalog:
            continue
        fw, supported = catalog[artifact_id]
        hits.append(
            _ManifestHit(
                "maven",
                dir_prefix,
                fw,
                supported,
                rel,
                _find_line(lines, artifact_id),
            )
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


def _parse_csproj(rel: str, dir_prefix: str, text: str) -> list[_ManifestHit]:
    cleaned = _XML_DOCTYPE_RE.sub("", _XML_COMMENT_RE.sub("", text))
    lines = text.splitlines()
    catalog = _FRAMEWORK_CATALOG["nuget"]
    hits: list[_ManifestHit] = []
    if sdk_m := _CSPROJ_SDK_RE.search(cleaned):
        sdk = sdk_m.group(1).strip().lower()
        if sdk in catalog:
            fw, supported = catalog[sdk]
            hits.append(
                _ManifestHit("nuget", dir_prefix, fw, supported, rel, _find_line(lines, sdk))
            )
    for m in _CSPROJ_PKG_RE.finditer(cleaned):
        pkg = m.group(1).strip()
        low = pkg.lower()
        if low not in catalog:
            continue
        fw, supported = catalog[low]
        hits.append(_ManifestHit("nuget", dir_prefix, fw, supported, rel, _find_line(lines, pkg)))
    return hits


def _scan_manifests(repo_root: Path) -> tuple[list[_ManifestHit], dict[str, set[str]]]:
    if not repo_root.is_dir():
        return [], {}
    hits: list[_ManifestHit] = []
    manifest_dirs: dict[str, set[str]] = {}
    for root, dirs, files in os.walk(repo_root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _IGNORE_DIRS and not d.startswith("."))
        rel_dir = Path(root).relative_to(repo_root).as_posix()
        dir_prefix = "" if rel_dir == "." else rel_dir
        for fname in sorted(files):
            rel = fname if not dir_prefix else f"{dir_prefix}/{fname}"
            fpath = Path(root) / fname
            if fname == "pyproject.toml" and (text := _read_text(fpath)) is not None:
                manifest_dirs.setdefault("pypi", set()).add(dir_prefix)
                hits.extend(_parse_pyproject(rel, dir_prefix, text))
            elif (
                fname.startswith("requirements")
                and fname.endswith(".txt")
                and not _REQ_DEV_RE.search(fname)
                and (text := _read_text(fpath)) is not None
            ):
                manifest_dirs.setdefault("pypi", set()).add(dir_prefix)
                hits.extend(_parse_requirements(rel, dir_prefix, text))
            elif fname == "package.json" and (text := _read_text(fpath)) is not None:
                manifest_dirs.setdefault("npm", set()).add(dir_prefix)
                hits.extend(_parse_package_json(rel, dir_prefix, text))
            elif fname == "go.mod" and (text := _read_text(fpath)) is not None:
                manifest_dirs.setdefault("go", set()).add(dir_prefix)
                hits.extend(_parse_go_mod(rel, dir_prefix, text))
            elif fname == "Cargo.toml" and (text := _read_text(fpath)) is not None:
                manifest_dirs.setdefault("cargo", set()).add(dir_prefix)
                hits.extend(_parse_cargo_toml(rel, dir_prefix, text))
            elif (
                fname == "pom.xml"
                and (text := _read_text(fpath, max_bytes=_POM_MAX_BYTES)) is not None
            ):
                manifest_dirs.setdefault("maven", set()).add(dir_prefix)
                hits.extend(_parse_pom_xml(rel, dir_prefix, text))
            elif (
                fname in ("build.gradle", "build.gradle.kts")
                and (text := _read_text(fpath)) is not None
            ):
                manifest_dirs.setdefault("maven", set()).add(dir_prefix)
                hits.extend(_parse_gradle(rel, dir_prefix, text))
            elif (
                fname.lower().endswith(".csproj")
                and (text := _read_text(fpath, max_bytes=1 << 20)) is not None
            ):
                manifest_dirs.setdefault("nuget", set()).add(dir_prefix)
                hits.extend(_parse_csproj(rel, dir_prefix, text))
    return hits, manifest_dirs


_LOW_ROUTE_COVERAGE_MIN_FILES = 4
_UNRESOLVED_API_VERSION_RE = re.compile(
    r"\{[A-Za-z_]\w*:apiVersion(?:[=?][^}]*)?\}|\bv\{version(?:[=?][^}]*)?\}",
    re.IGNORECASE,
)
_LOW_ROUTE_CALL_MAX_EXTRACTED = 10
_ROUTE_CALL_HINT_RE = re.compile(
    r"(?:^\s*@\s*\w+\.(?:get|post|put|patch|delete|head|options|route)\s*\("
    r"|\.(?:add_get|add_post|add_put|add_patch|add_delete|add_head|add_options|add_route)\s*\()",
    re.MULTILINE | re.IGNORECASE,
)


_UNDER_5_ROUTE_LIMIT = 5
_NEXT_ROUTE_FILE_RE = re.compile(r"(?:^|/)(?:app/(?:.+/)?route\.[tj]sx?|pages/api/.+\.[tj]sx?)$")
_DJANGO_URLS_FILE_RE = re.compile(r"(?:^|/)urls\.py$")
_UNDER_5_ROUTE_HINT_RE = re.compile(
    r"(?:^\s*@\s*\w+\.(?:get|post|put|patch|delete|head|options|route)\s*\("
    r"|\.(?:add_get|add_post|add_put|add_patch|add_delete|add_head|add_options|add_route)\s*\("
    r"|(?:^|[\s\[,])(?:path|re_path|url)\s*\("
    r"|\.register\s*\("
    r"|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"
    r"|export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"
    r"|\.(?:get|post|put|patch|delete|head|options|all)\s*\(\s*['\"`]/"
    r"|\bHandleFunc\s*\("
    r"|@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b"
    r"|\[Http(?:Get|Post|Put|Patch|Delete)\b)",
    re.MULTILINE,
)


def _has_in_file_under_extraction(repo_root: Path, route_files: set[str], route_count: int) -> bool:
    """Return True when a small-route unit has >= 4 route-call hints and < 25% extracted."""
    if route_count <= 0 or route_count > _LOW_ROUTE_CALL_MAX_EXTRACTED or not route_files:
        return False
    call_count = 0
    for rel in sorted(route_files):
        text = _read_text(repo_root / rel, max_bytes=1 << 20)
        if text is None:
            continue
        call_count += len(_ROUTE_CALL_HINT_RE.findall(text))
    return call_count >= _LOW_ROUTE_COVERAGE_MIN_FILES and route_count * 4 < call_count


def _has_under_5_route_evidence(repo_root: Path, unit_files: list[str], route_count: int) -> bool:
    """Return True when <5 routes were found but the unit shows evidence of more."""
    if route_count <= 0 or route_count >= _UNDER_5_ROUTE_LIMIT:
        return False
    route_defining_files = 0
    hint_count = 0
    for rel in unit_files:
        norm = rel.replace("\\", "/")
        is_route_file = bool(_NEXT_ROUTE_FILE_RE.search(norm) or _DJANGO_URLS_FILE_RE.search(norm))
        text = _read_text(repo_root / rel, max_bytes=1 << 20)
        file_hints = len(_UNDER_5_ROUTE_HINT_RE.findall(text)) if text is not None else 0
        if is_route_file or file_hints > 0:
            route_defining_files += 1
        hint_count += file_hints
        if max(route_defining_files, hint_count) > route_count:
            return True
    return False


def _strict_route_keyword_files(unit_files: list[str]) -> list[str]:
    """Return sorted unit files whose stem or directory matches route keywords."""
    matched: list[str] = []
    for p in unit_files:
        path_obj = Path(p)
        stem_tokens = re.split(r"[._-]+", path_obj.stem.lower())
        dir_tokens = re.split(r"[/._-]+", path_obj.parent.as_posix().lower())
        if any(t in _ROUTE_FILE_KEYWORDS for t in stem_tokens if t) or any(
            t in _ROUTE_DIR_KEYWORDS for t in dir_tokens if t
        ):
            matched.append(p)
    return sorted(matched)


def _candidate_route_files(unit_files: list[str]) -> list[str]:
    matched = _strict_route_keyword_files(unit_files)
    if matched:
        return matched[:20]
    return sorted(unit_files)[:15]


def detect_framework_coverage(
    repo_root: Path,
    file_rows: Iterable[Mapping[str, Any]],
    entrypoint_rows: Iterable[Mapping[str, Any]],
    symbol_rows: Iterable[Mapping[str, Any]] = (),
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

    symbol_to_file: dict[str, str] = {
        str(s["fqname"]): str(s["file_path"])
        for s in symbol_rows
        if s.get("fqname") and s.get("file_path")
    }

    http_routes_by_unit: dict[str, int] = {}
    http_route_files_by_unit: dict[str, set[str]] = {}
    http_all_route_files_by_unit: dict[str, set[str]] = {}
    unresolved_version_units: set[str] = set()
    for ep in entrypoint_rows:
        if str(ep.get("kind") or "").lower() != "http":
            continue
        if "<unknown>" in str(ep.get("route_or_trigger") or ""):
            continue
        orig_file = str(ep.get("file_path") or "")
        ep_file = orig_file
        uid = file_to_unit.get(ep_file)
        resolved_via_symbol = False
        if not uid and (sym := str(ep.get("symbol_fqname") or "")):
            ep_file = symbol_to_file.get(sym, "")
            uid = file_to_unit.get(ep_file)
            resolved_via_symbol = bool(uid)
        if uid:
            http_routes_by_unit[uid] = http_routes_by_unit.get(uid, 0) + 1
            http_all_route_files_by_unit.setdefault(uid, set()).add(ep_file)
            if not (resolved_via_symbol and orig_file):
                http_route_files_by_unit.setdefault(uid, set()).add(ep_file)
            if str(ep.get("confidence") or "") == "heuristic" and _UNRESOLVED_API_VERSION_RE.search(
                str(ep.get("route_or_trigger") or "")
            ):
                unresolved_version_units.add(uid)

    manifest_hits, manifest_dirs = _scan_manifests(repo_root)
    if not manifest_hits:
        return []

    unit_closest_hits: dict[str, list[_ManifestHit]] = {}
    manifest_files_with_routes: set[str] = set()
    for uid in sorted(unit_files):
        eco = unit_ecosystem.get(uid, "")
        eco_dirs = manifest_dirs.get(eco, ())
        if not eco_dirs:
            continue
        files = unit_files[uid]
        active_dirs: set[str] = set()
        for p in files:
            best = max(
                (d for d in eco_dirs if not d or p.startswith(d + "/")),
                key=len,
                default=None,
            )
            if best is not None:
                active_dirs.add(best)
        if not active_dirs:
            continue
        closest = [h for h in manifest_hits if h.ecosystem == eco and h.dir_prefix in active_dirs]
        if closest:
            unit_closest_hits[uid] = closest
            if http_routes_by_unit.get(uid, 0) > 0:
                for h in closest:
                    manifest_files_with_routes.add(h.file)

    diagnostics: list[dict[str, Any]] = []
    for uid, closest in unit_closest_hits.items():
        route_count = http_routes_by_unit.get(uid, 0)
        has_routes = route_count > 0
        strict_files = _strict_route_keyword_files(unit_files[uid])
        direct_route_files = http_route_files_by_unit.get(uid, set())
        all_route_files = http_all_route_files_by_unit.get(uid, set())

        def _is_low_coverage(
            route_files: set[str],
            strict_files: list[str] = strict_files,
            route_count: int = route_count,
        ) -> bool:
            covered_strict = sum(1 for f in strict_files if f in route_files)
            # Emit low_route_coverage when >= 4 strict keyword files and < 25% emit routes,
            # or when a single/few-file router extracts < 25% of its route-registration calls.
            return (
                len(strict_files) >= _LOW_ROUTE_COVERAGE_MIN_FILES
                and covered_strict * 4 < len(strict_files)
            ) or _has_in_file_under_extraction(repo_root, route_files, route_count)

        low_direct = _is_low_coverage(direct_route_files)
        low_all = (
            low_direct
            if all_route_files == direct_route_files
            else _is_low_coverage(all_route_files)
        )
        under_5_evidence = _has_under_5_route_evidence(repo_root, unit_files[uid], route_count)
        seen_fw: set[str] = set()
        candidates = _candidate_route_files(unit_files[uid])
        for hit in sorted(closest, key=lambda h: (h.framework, h.file, h.line)):
            if hit.framework in seen_fw:
                continue
            is_low_coverage = (
                (low_all if hit.framework in _IDL_FRAMEWORKS else low_direct)
                or (uid in unresolved_version_units)
                or under_5_evidence
            )
            if not hit.supported:
                reason = "unsupported_framework"
            elif is_low_coverage:
                reason = "low_route_coverage"
            elif not has_routes and hit.file not in manifest_files_with_routes:
                reason = "framework_detected_no_routes"
            else:
                continue
            seen_fw.add(hit.framework)
            diag: dict[str, Any] = {
                "unit_id": uid,
                "reason": reason,
                "framework": hit.framework,
                "manifest_evidence": {"file": hit.file, "line": hit.line},
                "candidate_route_files": candidates,
            }
            if under_5_evidence and reason == "low_route_coverage":
                diag["route_count"] = route_count
            diagnostics.append(diag)
    return diagnostics
