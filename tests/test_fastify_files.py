"""Which file of a project a load gives, for the Fastify login rules."""

from pathlib import Path

import pytest

from arch_indexer.core.fastify_files import ProjectFiles
from arch_indexer.core.tsconfig import TsConfigResolver
from arch_indexer.plugins.typescript_plugin import _resolve_ts_import


def _target(root: Path, files: dict[str, str], spec: str, rel: str = "src/app.ts") -> str | None:
    root = root / "repo"
    for name, text in {"src/app.ts": "", "src/kit.ts": "", **files}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        if text.startswith("@link "):
            (root / name).symlink_to(text[6:])
        else:
            (root / name).write_text(text)
    known = {p.relative_to(root).as_posix() for p in root.rglob("*.[cmjt]*") if p.is_file()}
    known = {f for f in known if f.endswith((".ts", ".js")) and not f.endswith(".d.ts")}
    config = TsConfigResolver.from_unit_dir(root, root)
    files_of = ProjectFiles(root, known, lambda s, cur: _resolve_ts_import(s, cur, known, config))
    return files_of(spec, rel)


@pytest.mark.parametrize("spec", ["./kit", "./kit.js", "../src/kit"])
def test_plain_path_gives_the_file(tmp_path: Path, spec: str):
    assert _target(tmp_path, {}, spec) == "src/kit.ts"


@pytest.mark.parametrize("spec", ["fastify", "node:path", "@fastify/jwt", "@prisma/client/x"])
def test_package_gives_no_file(tmp_path: Path, spec: str):
    assert _target(tmp_path, {}, spec) == ""


def test_folder_gives_its_index(tmp_path: Path):
    assert _target(tmp_path, {"src/lib/index.ts": ""}, "./lib") == "src/lib/index.ts"


def test_folder_with_the_name_of_the_file_is_no_twin(tmp_path: Path):
    assert _target(tmp_path, {"src/kit/other.ts": ""}, "./kit") == "src/kit.ts"


@pytest.mark.parametrize(
    "spec",
    [
        "",
        "./kit?v=1",
        "./kit#a",
        "./k%69t",
        "./k\\x69t",
        "/src/kit",
        "file:///src/kit",
        "data:text/javascript,1",
        "#kit",
        "./none",
    ],
)
def test_odd_or_missing_path_is_unsure(tmp_path: Path, spec: str):
    assert _target(tmp_path, {}, spec) is None


@pytest.mark.parametrize("spec", ["./k%69t", "./kit?v", "./kit#a"])
def test_file_whose_name_is_an_odd_path_is_unsure(tmp_path: Path, spec: str):
    assert _target(tmp_path, {f"src/{spec[2:]}.ts": ""}, spec) is None  # ``import`` takes kit.ts


@pytest.mark.parametrize(
    "spec",
    ["require-dir", "requireindex", "import-fresh", "proxyquire", "rewire", "jiti", "vm"]
    + [
        "node:vm",
        "node:module",
        "node:repl",
        "process",
        "node:inspector/promises",
        "module-alias",
        "app-module-path",
        "include-all",
    ],
)
def test_package_that_loads_files_is_unsure(tmp_path: Path, spec: str):
    assert _target(tmp_path, {}, spec) is None


@pytest.mark.parametrize(
    "twin",
    ["src/kit.js", "src/kit.json", "src/kit.node", "src/kit/index.js", "src/kit/package.json"]
    + ["src/kit"],
)
def test_file_with_a_twin_is_unsure(tmp_path: Path, twin: str):
    assert _target(tmp_path, {twin: ""}, "./kit") is None


@pytest.mark.parametrize(
    "twin", ["src/lib.js", "src/lib.json", "src/lib/index.js", "src/lib/package.json"]
)
def test_index_with_a_twin_is_unsure(tmp_path: Path, twin: str):
    assert _target(tmp_path, {"src/lib/index.ts": "", twin: ""}, "./lib") is None


def test_index_by_its_own_name_needs_no_package_file(tmp_path: Path):
    files = {"src/lib/index.ts": "", "src/lib/package.json": "{}"}
    assert _target(tmp_path, files, "./lib/index") == "src/lib/index.ts"


@pytest.mark.parametrize(
    "files, spec",
    [
        ({"src/link.ts": "@link kit.ts"}, "./link"),
        ({"src/lib/a.ts": "", "src/more": "@link lib"}, "./more/a"),
        ({"src/data.json": "@link kit.ts"}, "./data.json"),
    ],
)
def test_link_is_unsure(tmp_path: Path, files: dict[str, str], spec: str):
    assert _target(tmp_path, files, spec) is None


@pytest.mark.parametrize(
    "manifest",
    [
        '{"name": "own"}',
        '{"dependencies": {"own": "file:./lib"}}',
        '{"devDependencies": {"own": "link:../lib"}}',
        '{"dependencies": {"own": "workspace:*"}}',
        '{"dependencies": {"own": "^1.0.0"}, "resolutions": {"own": "portal:./lib"}}',
        '{"overrides": {"own": "./lib"}}',
    ],
)
def test_package_of_the_project_is_unsure(tmp_path: Path, manifest: str):
    assert _target(tmp_path, {"lib/package.json": manifest}, "own/kit") is None


def test_unreadable_manifest_is_passed_over(tmp_path: Path):
    assert _target(tmp_path, {"lib/package.json": "[1"}, "fastify") == ""


def test_path_name_of_the_nearest_config(tmp_path: Path):
    paths = '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./*"]}}}'
    files = {"app/tsconfig.json": paths, "app/a.ts": "", "app/b.ts": ""}
    assert _target(tmp_path, files, "@/b", "app/a.ts") == "app/b.ts"


def test_two_configs_that_disagree_are_unsure(tmp_path: Path):
    paths = '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./*"]}}}'
    files = {"tsconfig.json": paths, "app/tsconfig.json": paths, "b.ts": "", "app/b.ts": ""}
    assert _target(tmp_path, {**files, "app/a.ts": ""}, "@/b", "app/a.ts") is None


def test_one_sided_config_disagreement_is_unsure(tmp_path: Path):
    root_cfg = '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./*"]}}}'
    files = {
        "tsconfig.json": root_cfg,
        "app/tsconfig.json": "{}",
        "b.ts": "",
        "app/a.ts": "",
    }
    assert _target(tmp_path, files, "@/b", "app/a.ts") is None


def test_nested_tsconfig_variant_is_detected(tmp_path: Path):
    paths = '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./*"]}}}'
    files = {"app/tsconfig.app.json": paths, "app/a.ts": "", "app/b.ts": ""}
    assert _target(tmp_path, files, "@/b", "app/a.ts") == "app/b.ts"


@pytest.mark.parametrize(
    "files, spec",
    [
        ({"tsconfig.json": '{"compilerOptions": {"paths": {"@app/*": ["./src/*"]}}}'}, "@app/none"),
        (
            {
                "tsconfig.json": '{"compilerOptions": {"paths": {"@app/*": ["./src/*"]}}}',
                "src/auth.mts": "require('./kit')",
            },
            "@app/auth",
        ),
        (
            {
                "tsconfig.json": '{"compilerOptions": {"paths": {"utils/*": ["./src/*"]}}}',
                "src/auth.txt": "require('./kit')",
            },
            "utils/auth.txt",
        ),
        (
            {
                "tsconfig.json": '{"compilerOptions": {"baseUrl": "./src"}}',
                "src/auth.mts": "",
            },
            "auth",
        ),
        (
            {
                "tsconfig.json": '{"compilerOptions": {"baseUrl": "./src"}}',
                "src/auth.cts": "",
            },
            "auth.js",
        ),
        (
            {
                "tsconfig.json": '{"compilerOptions": {"baseUrl": "./src"}}',
                "src/auth/package.json": "{}",
            },
            "auth",
        ),
    ],
)
def test_unresolved_tsconfig_alias_or_baseurl_target_is_unsure(
    tmp_path: Path, files: dict[str, str], spec: str
):
    assert _target(tmp_path, files, spec) is None


def test_external_package_still_gives_no_file_with_tsconfig(tmp_path: Path):
    cfg = '{"compilerOptions": {"baseUrl": ".", "paths": {"@app/*": ["./src/*"]}}}'
    assert _target(tmp_path, {"tsconfig.json": cfg}, "fastify") == ""


def test_unreadable_data_file_is_unsure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src/app.ts").write_text("")
    secret = repo / "src/secret.txt"
    secret.write_text("plain")
    original = Path.read_bytes

    def read_bytes(self: Path) -> bytes:
        if self.resolve() == secret.resolve():
            raise PermissionError(self)
        return original(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    files_of = ProjectFiles(repo, {"src/app.ts"}, lambda s, cur: (False, "", ""))
    assert files_of("./secret.txt", "src/app.ts") is None


@pytest.mark.parametrize("name", ["a.json", "a.d.ts", "a.css", "a.sql"])
def test_data_gives_no_file(tmp_path: Path, name: str):
    text = "require('./kit')" if name in {"a.json", "a.d.ts"} else "@import 'x'; a { b: c }"
    assert _target(tmp_path, {f"src/{name}": text}, f"./{name}") == ""


@pytest.mark.parametrize("name", ["a.txt", "a.css", "a.jsx", "a.node"])
def test_code_in_a_file_that_is_not_read_is_unsure(tmp_path: Path, name: str):
    assert _target(tmp_path, {f"src/{name}": "require('./kit')"}, f"./{name}") is None


def test_built_addon_is_unsure(tmp_path: Path):
    assert _target(tmp_path, {"src/a.node": "x"}, "./a.node") is None


@pytest.mark.parametrize(
    "spec, expected",
    [
        ("pkg/../../tools", None),
        ("@scope/pkg/../../../tools", None),
        ("node:fs/../x", None),
        ("pkg/lib/a", ""),
        ("@scope/pkg/lib/a", ""),
    ],
)
def test_package_with_parent_segment_is_unsure(tmp_path: Path, spec: str, expected: str | None):
    assert _target(tmp_path, {}, spec) == expected
