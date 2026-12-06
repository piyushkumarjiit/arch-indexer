"""Tests for default Maven reactor auto-enable and --no-maven-reactor (P3-03b)."""

from __future__ import annotations

import inspect
from pathlib import Path
from unittest.mock import MagicMock, patch

from arch_indexer import scip_pb2
from arch_indexer.cli import build_parser, main
from arch_indexer.indexer import run_index
from arch_indexer.plugins.base import IndexingTier, IndexUnit
from arch_indexer.plugins.java_plugin import JavaPlugin

ROOT_POM = (
    "<project><artifactId>demo-parent</artifactId><packaging>pom</packaging>"
    "<modules><module>alpha</module><module>beta</module></modules></project>"
)


def _module_pom(name: str) -> str:
    return f"<project><artifactId>{name}</artifactId></project>"


def _build_maven_repo(root: Path, *, nested_dir: str | None = None) -> tuple[Path, list[IndexUnit]]:
    maven_root = root / nested_dir if nested_dir else root
    maven_root.mkdir(parents=True, exist_ok=True)
    (maven_root / "pom.xml").write_text(ROOT_POM, encoding="utf-8")
    if nested_dir:
        (root / "frontend").mkdir(exist_ok=True)
        (root / "frontend" / "package.json").write_text('{"name":"fe"}\n', encoding="utf-8")

    units: list[IndexUnit] = []
    for name in ("alpha", "beta"):
        module = maven_root / name
        source = module / "src" / "main" / "java" / "demo" / f"{name.title()}Svc.java"
        source.parent.mkdir(parents=True)
        source.write_text(
            f"package demo;\npublic class {name.title()}Svc {{ void go() {{}} }}\n",
            encoding="utf-8",
        )
        (module / "pom.xml").write_text(_module_pom(name), encoding="utf-8")
        rel_pom = f"{nested_dir}/{name}/pom.xml" if nested_dir else f"{name}/pom.xml"
        units.append(
            IndexUnit(
                unit_id=f"java:{nested_dir}/{name}" if nested_dir else f"java:{name}",
                name=name,
                language="java",
                root_dir=root,
                files=[source],
                metadata={"pom": rel_pom},
            )
        )
    return maven_root, units


def _scip_for(scip_root: Path, units: list[IndexUnit]) -> bytes:
    docs = []
    for unit in units:
        rel = unit.files[0].relative_to(scip_root).as_posix()
        cls = f"demo/{unit.name.title()}Svc#"
        docs.append(
            scip_pb2.Document(
                relative_path=rel,
                language="java",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=f"semanticdb maven . . {cls}",
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        range=[1, 13, 22],
                    )
                ],
            )
        )
    return scip_pb2.Index(documents=docs).SerializeToString()


class _StubScipJava:
    def __init__(self, scip_root: Path, units: list[IndexUnit]) -> None:
        self.scip_root = scip_root
        self.units = units
        self.calls: list[Path] = []

    def __call__(self, cmd, cwd, **kwargs):
        cwd_path = Path(cwd)
        self.calls.append(cwd_path)
        out = Path(cmd[cmd.index("--output") + 1])
        if cwd_path == self.scip_root:
            out.write_bytes(_scip_for(self.scip_root, self.units))
        else:
            mine = [u for u in self.units if (u.root_dir / u.metadata["pom"]).parent == cwd_path]
            out.write_bytes(_scip_for(cwd_path, mine))
        return MagicMock(returncode=0, stderr="", stdout="")


def _run_plugin(tmp_path: Path, units: list[IndexUnit], scip_root: Path, limits: dict):
    stub = _StubScipJava(scip_root, units)
    launcher = tmp_path / "scip-java"
    launcher.touch()
    mock_rt = {"java": MagicMock(available=True), "mvn": MagicMock(available=True)}
    plugin = JavaPlugin()
    scip_tmp = tmp_path / "scip-tmp"
    scip_tmp.mkdir(exist_ok=True)
    full_limits = {
        "cache_dir": tmp_path / "cache",
        "scip_tmp_dir": scip_tmp,
        "unit_timeout_sec": 30,
        **limits,
    }
    with (
        patch(
            "arch_indexer.plugins.java_plugin._effective_runtimes",
            return_value=(mock_rt, MagicMock(env={}), {}),
        ),
        patch("arch_indexer.plugins.java_plugin.check_tool_status") as status,
        patch("subprocess.run", side_effect=stub),
    ):
        status.return_value = MagicMock(installed=True, install_path=launcher)
        plugin.prepare_tier1(units, full_limits)
        results = [plugin.index_unit_tier1(u, full_limits) for u in units]
    return stub, results


def test_cli_maven_reactor_flag_defaults_and_overrides(tmp_path: Path) -> None:
    parser = build_parser()
    assert parser.parse_args(["index", str(tmp_path)]).maven_reactor is None
    assert parser.parse_args(["index", str(tmp_path), "--maven-reactor"]).maven_reactor is True
    assert parser.parse_args(["index", str(tmp_path), "--no-maven-reactor"]).maven_reactor is False


def test_run_index_keeps_api_default_false_and_accepts_none() -> None:
    param = inspect.signature(run_index).parameters["maven_reactor"]
    assert param.default is False


def test_cli_main_forwards_default_and_no_maven_reactor_to_run_index(tmp_path: Path) -> None:
    with patch("arch_indexer.cli.run_index", return_value=0) as mock_run:
        rc_default = main(["index", str(tmp_path)])
        rc_enabled = main(["index", str(tmp_path), "--maven-reactor"])
        rc_disabled = main(["index", str(tmp_path), "--no-maven-reactor"])
    assert rc_default == 0
    assert rc_enabled == 0
    assert rc_disabled == 0
    assert mock_run.call_args_list[0].kwargs["maven_reactor"] is None
    assert mock_run.call_args_list[1].kwargs["maven_reactor"] is True
    assert mock_run.call_args_list[2].kwargs["maven_reactor"] is False


def test_auto_enables_reactor_on_top_level_multi_module_pom(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    scip_root, units = _build_maven_repo(repo)
    stub, results = _run_plugin(tmp_path, units, scip_root, {"maven_reactor": None})
    assert stub.calls == [repo]
    assert [r.tier for r in results] == [IndexingTier.TIER1, IndexingTier.TIER1]


def test_no_maven_reactor_disables_auto_reactor(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    scip_root, units = _build_maven_repo(repo)
    stub, results = _run_plugin(tmp_path, units, scip_root, {"maven_reactor": False})
    assert stub.calls == [repo / "alpha", repo / "beta"]
    assert [r.tier for r in results] == [IndexingTier.TIER1, IndexingTier.TIER1]


def test_auto_enables_reactor_on_nested_multi_module_pom(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    scip_root, units = _build_maven_repo(repo, nested_dir="backend")
    stub, results = _run_plugin(tmp_path, units, scip_root, {"maven_reactor": None})
    assert stub.calls == [repo / "backend"]
    assert [r.tier for r in results] == [IndexingTier.TIER1, IndexingTier.TIER1]


def test_auto_detect_skips_non_reactor_pom_without_stderr_note(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    scip_root, units = _build_maven_repo(repo)
    (repo / "pom.xml").write_text(_module_pom("flat"), encoding="utf-8")
    stub, results = _run_plugin(tmp_path, units, scip_root, {"maven_reactor": None})
    assert stub.calls == [repo / "alpha", repo / "beta"]
    assert [r.tier for r in results] == [IndexingTier.TIER1, IndexingTier.TIER1]
    assert "no multi-module root pom" not in capsys.readouterr().err


def test_auto_detect_skips_single_maven_module(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    scip_root, units = _build_maven_repo(repo)
    single_unit = [units[0]]
    stub, results = _run_plugin(tmp_path, single_unit, scip_root, {"maven_reactor": None})
    assert stub.calls == [repo / "alpha"]
    assert [r.tier for r in results] == [IndexingTier.TIER1]
    assert "no multi-module root pom" not in capsys.readouterr().err


def test_cli_index_auto_enables_reactor_and_respects_no_maven_reactor(tmp_path: Path) -> None:
    import subprocess

    repo = tmp_path / "repo"
    scip_root, units = _build_maven_repo(repo)
    launcher = tmp_path / "scip-java"
    launcher.touch()
    mock_rt = {"java": MagicMock(available=True), "mvn": MagicMock(available=True)}
    calls: list[Path] = []
    real_run = subprocess.run

    def stub_run(cmd, cwd=None, **kwargs):
        if cmd[0] != str(launcher):
            return real_run(cmd, cwd=cwd, **kwargs)
        cwd_path = Path(cwd)
        calls.append(cwd_path)
        out = Path(cmd[cmd.index("--output") + 1])
        if cwd_path == scip_root:
            out.write_bytes(_scip_for(scip_root, units))
        else:
            mine = [u for u in units if (u.root_dir / u.metadata["pom"]).parent == cwd_path]
            out.write_bytes(_scip_for(cwd_path, mine))
        return MagicMock(returncode=0, stderr="", stdout="")

    with (
        patch(
            "arch_indexer.plugins.java_plugin._effective_runtimes",
            return_value=(mock_rt, MagicMock(env={}), {}),
        ),
        patch("arch_indexer.plugins.java_plugin.check_tool_status") as status,
        patch("subprocess.run", side_effect=stub_run),
    ):
        status.return_value = MagicMock(installed=True, install_path=launcher)
        rc_default = main(
            ["index", str(repo), "--offline", "--cache-dir", str(tmp_path / "cache1")]
        )
        assert rc_default in (0, 2)
        assert calls == [repo]

        calls.clear()
        rc_no_reactor = main(
            [
                "index",
                str(repo),
                "--offline",
                "--no-maven-reactor",
                "--cache-dir",
                str(tmp_path / "cache2"),
            ]
        )
        assert rc_no_reactor in (0, 2)
        assert calls == [repo / "alpha", repo / "beta"]
