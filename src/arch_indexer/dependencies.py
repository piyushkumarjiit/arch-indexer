# SPDX-License-Identifier: FSL-1.1-ALv2
"""Build ``docs/arch/dependencies.json`` (schema_version ``1.0``, spec §6.4)."""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from arch_indexer.graph_rules import BoundaryRuleIndex
from arch_indexer.packages import canonical_root
from arch_indexer.rule_engine import BoundaryRule

DEPENDENCIES_SCHEMA_VERSION = "1.0"
_MAX_SITES = 20
_LANGUAGE_ECOSYSTEM = {
    "python": "pypi",
    "typescript": "npm",
    "javascript": "npm",
    "java": "maven",
    "go": "go",
    "rust": "cargo",
    "csharp": "nuget",
}
_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_GRADLE_COORD_RE = re.compile(
    r"""['"]([A-Za-z0-9_.-]+\.[A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)(?::[^'"]*)?['"]"""
)
_GRADLE_NAMED_RE = re.compile(
    r"""\bgroup\s*[:=]\s*['"]([A-Za-z0-9_.-]+)['"]\s*,\s*name\s*[:=]\s*['"]([A-Za-z0-9_.-]+)['"]"""
)
_GRADLE_TEST_CONFIG_RE = re.compile(r"^\s*\w*[Tt]est\w*\s*[(\s'\"]")
_DEV_TEST_GROUP_RE = re.compile(
    r"(?:^|[-_.])(?:dev|test|tests|testing|lint|docs?|ci)(?:$|[-_.])", re.I
)


def _parse_package_json(
    path: Path, rel_path: str, *, raw: bool = False, include_dev: bool = True
) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return out
    if not isinstance(data, dict):
        return out
    sections = (
        ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
        if include_dev
        else ("dependencies", "peerDependencies", "optionalDependencies")
    )
    for section in sections:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg in deps:
            coord = str(pkg) if raw else canonical_root(str(pkg))
            if coord:
                out.append(("npm", coord, 1))
    return out


def _parse_pyproject_toml(
    path: Path, rel_path: str, *, raw: bool = False, include_dev: bool = True
) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return out
    project = data.get("project")
    deps: list[str] = []
    if isinstance(project, dict) and isinstance(project.get("dependencies"), list):
        deps.extend(str(d) for d in project["dependencies"] if isinstance(d, str))
    opt = project.get("optional-dependencies") if isinstance(project, dict) else None
    if isinstance(opt, dict):
        for group_name, group in opt.items():
            if not include_dev and _DEV_TEST_GROUP_RE.search(str(group_name)):
                continue
            if isinstance(group, list):
                deps.extend(str(d) for d in group if isinstance(d, str))
    for spec in deps:
        m = _PEP508_NAME_RE.match(spec)
        if m:
            norm = m.group(1).lower().replace("-", "_")
            pkg = norm if raw else canonical_root(norm)
            if pkg:
                out.append(("pypi", pkg, 1))
    return out


def _parse_requirements_txt(
    path: Path, rel_path: str, *, raw: bool = False, include_dev: bool = True
) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    if not include_dev and _DEV_TEST_GROUP_RE.search(path.stem):
        return out
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:")):
            continue
        m = _REQ_NAME_RE.match(line)
        if m:
            norm = m.group(1).lower().replace("-", "_")
            pkg = norm if raw else canonical_root(norm)
            if pkg:
                out.append(("pypi", pkg, idx))
    return out


def _parse_pom_xml(
    path: Path, rel_path: str, *, raw: bool = False, include_dev: bool = True
) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    try:
        tree = ET.parse(path)
    except (OSError, ET.ParseError):
        return out
    root = tree.getroot()
    for dep in root.iter():
        if dep.tag.endswith("}dependency") or dep.tag == "dependency":
            gid = ""
            aid = ""
            scope = ""
            for child in dep:
                tag = child.tag.rsplit("}", 1)[-1]
                if tag == "groupId" and child.text:
                    gid = child.text.strip()
                elif tag == "artifactId" and child.text:
                    aid = child.text.strip()
                elif tag == "scope" and child.text:
                    scope = child.text.strip().lower()
            if not include_dev and scope == "test":
                continue
            if gid and not gid.startswith("${"):
                coord = (
                    (f"{gid}:{aid}" if aid else gid)
                    if raw
                    else canonical_root(f"{gid}.{aid}" if aid else gid)
                )
                if coord:
                    out.append(("maven", coord, 1))
    return out


def _parse_go_mod(path: Path, rel_path: str, *, raw: bool = False) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    in_require_block = False
    for idx, raw_line in enumerate(lines, start=1):
        code = raw_line.split("//", 1)[0].strip()
        if not code:
            continue
        if in_require_block:
            if code.startswith(")"):
                in_require_block = False
                continue
            mod_token = code.split()[0].strip("\"'")
            coord = mod_token if raw else canonical_root(mod_token, language="go")
            if coord:
                out.append(("go", coord, idx))
            continue
        if re.match(r"^require\s*\($", code):
            in_require_block = True
            continue
        m = re.match(r"^require\s+(\S+)\s+\S+", code)
        if m:
            mod_token = m.group(1).strip("\"'")
            coord = mod_token if raw else canonical_root(mod_token, language="go")
            if coord:
                out.append(("go", coord, idx))
    return out


def _parse_gradle_build(
    path: Path, rel_path: str, *, raw: bool = False, include_dev: bool = True
) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    cleaned = re.sub(
        r"/\*.*?\*/",
        lambda m: "\n" * m.group(0).count("\n"),
        raw_text,
        flags=re.DOTALL,
    )
    for idx, line in enumerate(cleaned.splitlines(), start=1):
        code = line.split("//", 1)[0]
        if not code.strip():
            continue
        if not include_dev and _GRADLE_TEST_CONFIG_RE.match(code):
            continue
        for m in _GRADLE_COORD_RE.finditer(code):
            prefix = code[: m.start()]
            if prefix.rstrip().endswith(("://", ":")):
                continue
            gid, aid = m.group(1), m.group(2)
            if not gid.startswith("${") and not aid.startswith("${"):
                coord = f"{gid}:{aid}" if raw else canonical_root(f"{gid}.{aid}")
                if coord:
                    out.append(("maven", coord, idx))
        for m in _GRADLE_NAMED_RE.finditer(code):
            gid, aid = m.group(1), m.group(2)
            if not gid.startswith("${") and not aid.startswith("${"):
                coord = f"{gid}:{aid}" if raw else canonical_root(f"{gid}.{aid}")
                if coord:
                    out.append(("maven", coord, idx))
    return out


def _parse_gradle_catalog(
    path: Path, rel_path: str, *, raw: bool = False
) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return out
    libraries = data.get("libraries")
    if not isinstance(libraries, dict):
        return out
    for entry in libraries.values():
        gid = ""
        aid = ""
        if isinstance(entry, str):
            parts = entry.split(":")
            if len(parts) >= 2:
                gid, aid = parts[0].strip(), parts[1].strip()
        elif isinstance(entry, dict):
            module = entry.get("module")
            if isinstance(module, str) and ":" in module:
                gid, aid = (p.strip() for p in module.split(":", 1))
            elif isinstance(entry.get("group"), str) and isinstance(entry.get("name"), str):
                gid, aid = entry["group"].strip(), entry["name"].strip()
        if gid and aid:
            coord = f"{gid}:{aid}" if raw else canonical_root(f"{gid}.{aid}")
            if coord:
                out.append(("maven", coord, 1))
    return out


def _parse_cargo_toml(
    path: Path, rel_path: str, *, include_dev: bool = True
) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return out
    dep_keys = (
        ("dependencies", "dev-dependencies", "build-dependencies")
        if include_dev
        else ("dependencies",)
    )
    tables: list[dict[str, Any]] = []
    for key in dep_keys:
        if isinstance(data.get(key), dict):
            tables.append(data[key])
    ws = data.get("workspace")
    if isinstance(ws, dict) and isinstance(ws.get("dependencies"), dict):
        tables.append(ws["dependencies"])
    target = data.get("target")
    if isinstance(target, dict):
        for cfg in target.values():
            if isinstance(cfg, dict):
                for key in dep_keys:
                    if isinstance(cfg.get(key), dict):
                        tables.append(cfg[key])
    for tbl in tables:
        for name, spec in tbl.items():
            pkg_name = (
                spec.get("package")
                if isinstance(spec, dict) and isinstance(spec.get("package"), str)
                else name
            )
            croot = canonical_root(str(pkg_name).replace("-", "_"))
            if croot:
                out.append(("cargo", croot, 1))
    return out


def _cargo_package_names(manifests: list[tuple[str, Path]]) -> frozenset[str]:
    names: set[str] = {"crate", "self", "super", "std", "core", "alloc", "proc_macro", "test"}
    for _rel, full in manifests:
        if full.name != "Cargo.toml":
            continue
        try:
            data = tomllib.loads(full.read_text(encoding="utf-8"))
        except Exception:
            continue
        pkg = data.get("package")
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
            names.add(pkg["name"].strip().lower().replace("-", "_"))
    return frozenset(names)


_NUGET_XML_MAX_BYTES = 1 << 20
_NUGET_SKIP_RE = re.compile(
    r"<!--.*?-->|<!DOCTYPE(?:[^\[>]|\[[^\]]*\])*>", re.DOTALL | re.IGNORECASE
)
_NUGET_PKG_RE = re.compile(r"<(?:[\w.-]+:)?(PackageReference|PackageVersion|package)(\s[^<>]*)?/?>")
_NUGET_ATTR_RE = re.compile(r"""(?<![\w.:-])(Include|Update|id)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_NUGET_XML_ESCAPES = (
    ("&lt;", "<"),
    ("&gt;", ">"),
    ("&quot;", '"'),
    ("&apos;", "'"),
    ("&amp;", "&"),
)


def _parse_nuget_xml(path: Path, rel_path: str) -> list[tuple[str, str, int]]:
    """Extract NuGet PackageReference / PackageVersion / package ids from MSBuild XML."""
    del rel_path
    out: list[tuple[str, str, int]] = []
    try:
        with path.open("rb") as fh:
            raw = fh.read(_NUGET_XML_MAX_BYTES)
    except OSError:
        return out
    text = _NUGET_SKIP_RE.sub(
        lambda m: "\n" * m.group(0).count("\n"), raw.decode("utf-8", errors="replace")
    )
    for match in _NUGET_PKG_RE.finditer(text):
        attrs: dict[str, str] = {}
        for attr in _NUGET_ATTR_RE.finditer(match.group(2) or ""):
            val = attr.group(2) if attr.group(2) is not None else attr.group(3)
            for esc, ch in _NUGET_XML_ESCAPES:
                val = val.replace(esc, ch)
            attrs[attr.group(1)] = val.strip()
        tag = match.group(1)
        if tag in ("PackageReference", "PackageVersion"):
            pkg = attrs.get("Include") or attrs.get("Update") or ""
        else:
            pkg = attrs.get("id") or ""
        if not pkg or pkg.startswith("$("):
            continue
        line_no = text[: match.start()].count("\n") + 1
        out.append(("nuget", pkg, line_no))
    return out


def discover_manifests(repo_path: Path, rel_paths: list[str]) -> list[tuple[str, Path]]:
    """Return ``(rel_path, full_path)`` for supported package manifest files in ``rel_paths``."""
    out: list[tuple[str, Path]] = []
    for rel in sorted(rel_paths):
        name = Path(rel).name
        norm_rel = rel.replace("\\", "/")
        if (
            name
            in ("package.json", "pyproject.toml", "pom.xml", "build.gradle", "build.gradle.kts")
            or norm_rel == "gradle/libs.versions.toml"
            or norm_rel.endswith("/gradle/libs.versions.toml")
            or name in ("go.mod", "Cargo.toml", "Directory.Packages.props", "packages.config")
            or name.lower().endswith(".csproj")
            or (name.startswith("requirements") and name.endswith(".txt"))
        ):
            full = repo_path / rel
            if full.is_file():
                out.append((rel, full))
    return out


def _manifest_entries(
    manifests: list[tuple[str, Path]], *, raw: bool = False, include_dev: bool = True
) -> list[tuple[str, str, str, int]]:
    """Return ``(ecosystem, package, rel_path, line)`` tuples from manifest files."""
    entries: list[tuple[str, str, str, int]] = []
    for rel, full in manifests:
        name = full.name
        if name == "package.json":
            rows = _parse_package_json(full, rel, raw=raw, include_dev=include_dev)
        elif name == "pyproject.toml":
            rows = _parse_pyproject_toml(full, rel, raw=raw, include_dev=include_dev)
        elif name == "pom.xml":
            rows = _parse_pom_xml(full, rel, raw=raw, include_dev=include_dev)
        elif name == "go.mod":
            rows = _parse_go_mod(full, rel, raw=raw)
        elif name == "Cargo.toml":
            rows = _parse_cargo_toml(full, rel, include_dev=include_dev)
        elif name in ("build.gradle", "build.gradle.kts"):
            rows = _parse_gradle_build(full, rel, raw=raw, include_dev=include_dev)
        elif name == "libs.versions.toml":
            rows = _parse_gradle_catalog(full, rel, raw=raw)
        elif name.startswith("requirements") and name.endswith(".txt"):
            rows = _parse_requirements_txt(full, rel, raw=raw, include_dev=include_dev)
        elif name.lower().endswith(".csproj") or name in (
            "Directory.Packages.props",
            "packages.config",
        ):
            rows = _parse_nuget_xml(full, rel)
        else:
            rows = []
        for eco, pkg, line in rows:
            entries.append((eco, pkg, rel, line))
    return entries


def manifest_raw_entries(
    manifests: list[tuple[str, Path]], *, include_dev: bool = True
) -> list[tuple[str, str, str, int]]:
    """Return ``(ecosystem, raw_coordinate, rel_path, line)`` tuples before canonical truncation."""
    return _manifest_entries(manifests, raw=True, include_dev=include_dev)


def _go_mod_module_paths(manifests: list[tuple[str, Path]]) -> tuple[str, ...]:
    paths: list[str] = []
    for _rel, full in manifests:
        if full.name != "go.mod":
            continue
        try:
            text = full.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        m = re.search(r"^\s*module\s+(\S+)", text, re.MULTILINE)
        if m:
            mod_path = m.group(1).strip("\"'").lower()
            if mod_path:
                paths.append(mod_path)
    return tuple(paths)


def build_dependencies(
    import_facts: list[dict[str, Any]],
    unresolved_rows: list[dict[str, Any]],
    manifests: list[tuple[str, Path]],
    *,
    boundary_rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
    classifier: BoundaryRuleIndex | None = None,
    file_ecosystem: dict[str, str] | None = None,
    internal_modules: set[str] | None = None,
) -> dict[str, Any]:
    """Assemble deterministic ``dependencies.json`` payload (spec §6.4)."""
    active_classifier = classifier if classifier is not None else BoundaryRuleIndex(boundary_rules)
    eco_map = file_ecosystem or {}
    internal = internal_modules or set()
    go_internal_prefixes = _go_mod_module_paths(manifests)
    cargo_internal_crates = _cargo_package_names(manifests)
    grouped: dict[tuple[str, str], dict[tuple[str, int], None]] = {}

    def record(ecosystem: str, raw_pkg: str, path: str, line: int) -> None:
        if not raw_pkg or raw_pkg.startswith("."):
            return
        if raw_pkg in internal:
            return
        if ecosystem == "go" and go_internal_prefixes:
            raw_low = raw_pkg.lower()
            if any(raw_low == mod or raw_low.startswith(f"{mod}/") for mod in go_internal_prefixes):
                return
        if (
            ecosystem == "cargo"
            and raw_pkg.lower().replace("-", "_").split("::", 1)[0].split(".", 1)[0]
            in cargo_internal_crates
        ):
            return
        pkg = (
            raw_pkg.strip().lower()
            if ecosystem == "nuget"
            else canonical_root(raw_pkg, language="go" if ecosystem == "go" else None)
        )
        if not pkg or pkg in internal:
            return
        sites = grouped.setdefault((ecosystem, pkg), {})
        sites.setdefault((path, int(line or 1)), None)

    for fact in import_facts:
        if fact.get("kind") != "import":
            continue
        fpath = fact["file_path"]
        eco = eco_map.get(fpath)
        if not eco:
            ext = Path(fpath).suffix.lower()
            eco = (
                "pypi"
                if ext == ".py"
                else (
                    "npm"
                    if ext in (".ts", ".tsx", ".js", ".jsx")
                    else "maven"
                    if ext == ".java"
                    else "go"
                    if ext == ".go"
                    else "cargo"
                    if ext == ".rs"
                    else "nuget"
                    if ext == ".cs"
                    else "unknown"
                )
            )
        raw = fact.get("name_text") or fact.get("name_fqname") or ""
        record(eco, str(raw), fpath, int(fact.get("line") or 1))

    for row in unresolved_rows:
        fpath = row["file_path"]
        lang = row.get("language")
        eco = eco_map.get(fpath) or _LANGUAGE_ECOSYSTEM.get(str(lang or "").lower(), "unknown")
        raw = str(row.get("raw_symbol") or "")
        if not raw:
            continue
        record(eco, raw, fpath, int(row.get("line") or 1))

    for eco, pkg, rel, line in _manifest_entries(manifests):
        record(eco, pkg, rel, line)

    packages: list[dict[str, Any]] = []
    for ecosystem, pkg in sorted(grouped):
        all_sites = sorted(grouped[(ecosystem, pkg)])
        site_objs = [{"path": p, "line": ln} for p, ln in all_sites[:_MAX_SITES]]

        hit = active_classifier.classify_token_rule(pkg, ecosystem=ecosystem)
        if hit is not None:
            boundary, b_kind, _canon, label, rule_id = hit
            classification: dict[str, Any] | None = {
                "rule_id": rule_id,
                "boundary": boundary,
                "kind": b_kind,
                "label": label,
            }
            if rule_id.startswith("repo:"):
                source = "repo"
            elif rule_id.startswith("builtin:"):
                source = "builtin"
            else:
                source = "builtin"
        else:
            classification = None
            source = "none"

        packages.append(
            {
                "package": pkg,
                "ecosystem": ecosystem,
                "sites": site_objs,
                "site_count": len(all_sites),
                "classification": classification,
                "source": source,
            }
        )

    return {
        "schema_version": DEPENDENCIES_SCHEMA_VERSION,
        "packages": packages,
    }
