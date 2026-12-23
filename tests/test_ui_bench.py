# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Playwright UI & Visual-Flow benchmark harness (U-4)."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from arch_indexer.bench.ui_bench import (
    FROZEN_TASK_IDS,
    _exec_task,
    detect_box_overlaps,
    evaluate_visual_flows,
    measure_viewer_load,
    run_ui_bench,
)
from arch_indexer.bench.ui_bench import (
    main as ui_bench_main,
)
from arch_indexer.cli import EXIT_DELTA_DETECTED, main
from arch_indexer.viewer import has_viewer_v2_dist


def test_frozen_task_ids_count() -> None:
    assert 8 <= len(FROZEN_TASK_IDS) <= 10


def test_detect_box_overlaps_zero_and_collision() -> None:
    disjoint = [
        {"x": 0.0, "y": 0.0, "width": 100.0, "height": 50.0},
        {"x": 100.0, "y": 0.0, "width": 100.0, "height": 50.0},
    ]
    assert detect_box_overlaps(disjoint) == []
    colliding = [
        {"x": 0.0, "y": 0.0, "width": 100.0, "height": 50.0},
        {"x": 80.0, "y": 20.0, "width": 100.0, "height": 50.0},
    ]
    assert detect_box_overlaps(colliding) == [(0, 1)]


def test_measure_viewer_load_console_error_and_budget() -> None:
    listeners: dict[str, Any] = {}
    page = MagicMock()
    page.on.side_effect = lambda ev, fn: listeners.__setitem__(ev, fn)

    def fake_goto(url: str) -> None:
        if "err" in url:
            msg = MagicMock(type="error", text="Uncaught ReferenceError")
            listeners["console"](msg)

    page.goto.side_effect = fake_goto
    with (
        patch("arch_indexer.bench.ui_bench.wait_layout_settled"),
        patch(
            "arch_indexer.bench.ui_bench.collect_card_boxes",
            return_value=[{"x": 0.0, "y": 0.0, "width": 80.0, "height": 40.0}],
        ),
    ):
        ok = measure_viewer_load(page, "file:///ok.html", paint_budget_s=5.0)
        assert ok["passed"] is True
        assert ok["console_errors"] == []

        bad = measure_viewer_load(page, "file:///err.html", paint_budget_s=5.0)
        assert bad["passed"] is False
        assert bad["console_errors"] == ["Uncaught ReferenceError"]


def test_measure_viewer_load_removes_listeners_on_error() -> None:
    page = MagicMock()
    page.goto.side_effect = RuntimeError("navigation failed")
    with pytest.raises(RuntimeError, match="navigation failed"):
        measure_viewer_load(page, "file:///boom.html")
    removed = [call.args[0] for call in page.remove_listener.call_args_list]
    assert removed == ["console", "pageerror"]


def test_measure_viewer_load_ignores_only_optional_overlay_probe_404() -> None:
    """The viewer's speculative live-overlay probe 404 is not a viewer error,
    but a failed load of any required asset still is."""
    listeners: dict[str, Any] = {}
    page = MagicMock()
    page.on.side_effect = lambda ev, fn: listeners.__setitem__(ev, fn)
    failed = "Failed to load resource: the server responded with a status of 404 (Not found)"

    def fake_goto(url: str) -> None:
        listeners["console"](
            MagicMock(
                type="error",
                text=failed,
                location={"url": "http://127.0.0.1:1/arch/runtime-overlay.v1.json"},
            )
        )
        if "broken" in url:
            listeners["console"](
                MagicMock(type="error", text=failed, location={"url": "http://127.0.0.1:1/app.js"})
            )

    page.goto.side_effect = fake_goto
    with (
        patch("arch_indexer.bench.ui_bench.wait_layout_settled"),
        patch("arch_indexer.bench.ui_bench.collect_card_boxes", return_value=[]),
    ):
        ok = measure_viewer_load(page, "http://127.0.0.1:1/flow-viewer.html", paint_budget_s=5.0)
        assert ok["console_errors"] == []
        assert ok["passed"] is True

        bad = measure_viewer_load(page, "http://127.0.0.1:1/broken.html", paint_budget_s=5.0)
        assert bad["console_errors"] == [failed]
        assert bad["passed"] is False


def _make_drawer_item(path: str, *, hops: int = 2, route_only: bool = False) -> MagicMock:
    item = MagicMock()
    path_loc = MagicMock()
    path_loc.first.inner_text.return_value = path
    hops_loc = MagicMock()
    hops_loc.count.return_value = 1 if hops > 0 else 0
    auth_loc = MagicMock()
    auth_loc.count.return_value = 1 if route_only else 0

    def sub_locator(sel: str, **kwargs: Any) -> MagicMock:
        if "arch-flows-drawer-path" in sel:
            return path_loc
        if "arch-flows-drawer-hops" in sel:
            return hops_loc
        if "arch-flows-drawer-auth" in sel and kwargs.get("has_text") == "route only":
            return auth_loc
        return MagicMock()

    item.locator.side_effect = sub_locator
    return item


def test_evaluate_visual_flows_threshold_and_empty() -> None:
    page = MagicMock()
    assert evaluate_visual_flows(page, [])["passed"] is True

    route_only_item = _make_drawer_item("GET /health", hops=0, route_only=True)
    steppable_item = _make_drawer_item("GET /items", hops=2, route_only=False)
    items_loc = MagicMock()
    items_loc.count.return_value = 2
    items_loc.nth.side_effect = lambda i: [route_only_item, steppable_item][i]

    drawer_loc = MagicMock()
    drawer_loc.count.return_value = 1
    toggle_loc = MagicMock()
    toggle_loc.first.count.return_value = 1
    banner_loc = MagicMock()
    banner_loc.count.return_value = 0

    def locator_dispatch(sel: str) -> MagicMock:
        if "flows-drawer-item" in sel:
            return items_loc
        if "flows-drawer-toggle" in sel:
            return toggle_loc
        if "flows-drawer" in sel:
            return drawer_loc
        if "flow-banner" in sel:
            return banner_loc
        return MagicMock()

    page.locator.side_effect = locator_dispatch
    steps = [{"node_id": "GET /items", "file": "app.py"}, {"node_id": "redis", "file": "app.py"}]
    key_flows = [{"id": "f1", "entry": "GET /items", "ends_at": "redis"}]
    with patch("arch_indexer.bench.ui_bench.step_through_flow", return_value=steps) as step_mock:
        res = evaluate_visual_flows(page, key_flows)
    assert res["matched"] == 1
    assert res["denominator"] == 1
    assert res["passed"] is True
    toggle_loc.first.click.assert_not_called()
    route_only_item.click.assert_not_called()
    steppable_item.click.assert_called_once()
    step_mock.assert_called_once_with(page)

    miss_flows = [
        {"id": "f1", "entry": "GET /items", "ends_at": "redis"},
        {"id": "f2", "entry": "POST /other", "ends_at": "postgres"},
    ]
    with patch("arch_indexer.bench.ui_bench.step_through_flow", return_value=steps):
        miss = evaluate_visual_flows(page, miss_flows)
    assert miss["matched"] == 1
    assert miss["pass_rate"] == 0.5
    assert miss["passed"] is False


def test_exec_task_drill_drawer_and_step_flow() -> None:
    page = MagicMock()
    drill_btn = MagicMock()
    drill_btn.first.count.return_value = 1
    drawer_loc = MagicMock()
    drawer_loc.count.return_value = 1
    toggle_loc = MagicMock()
    toggle_loc.first.count.return_value = 1
    route_only_item = _make_drawer_item("GET /health", hops=0, route_only=True)
    steppable_item = _make_drawer_item("GET /items", hops=2, route_only=False)
    items_loc = MagicMock()
    items_loc.count.return_value = 2
    items_loc.nth.side_effect = lambda i: [route_only_item, steppable_item][i]
    banner_loc = MagicMock()
    banner_loc.count.return_value = 0

    def locator_dispatch(sel: str) -> MagicMock:
        if "arch-node-drill-btn" in sel:
            return drill_btn
        if "flows-drawer-item" in sel:
            return items_loc
        if "flows-drawer-toggle" in sel:
            return toggle_loc
        if "flows-drawer" in sel:
            return drawer_loc
        if "flow-banner" in sel:
            return banner_loc
        return MagicMock()

    page.locator.side_effect = locator_dispatch

    with (
        patch("arch_indexer.bench.ui_bench.wait_layout_settled"),
        patch("arch_indexer.bench.ui_bench.collect_card_boxes", return_value=[]),
    ):
        passed, _, _ = _exec_task(page, "drill_part_and_group")
    assert passed is True
    drill_btn.first.click.assert_called_once()

    passed, _, _ = _exec_task(page, "search_flows_drawer")
    assert passed is True
    toggle_loc.first.click.assert_not_called()

    steps = [{"node_id": "GET /items", "file": "app.py"}, {"node_id": "redis", "file": "app.py"}]
    with patch("arch_indexer.bench.ui_bench.step_through_flow", return_value=steps) as step_mock:
        passed, _, detail = _exec_task(page, "step_visual_flow")
    assert passed is True
    assert detail == "stepped=2"
    steppable_item.click.assert_called_once()
    step_mock.assert_called_once_with(page)


def test_cli_main_missing_key_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="key file not found"):
        ui_bench_main([str(tmp_path), "--key-file", str(tmp_path / "missing.json")])


def test_run_ui_bench_missing_viewer(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        run_ui_bench(tmp_path)


def _chromium_available() -> bool:
    try:
        import playwright  # noqa: F401
    except ImportError:
        return False
    return bool(
        shutil.which("chromium")
        or shutil.which("chromium-browser")
        or shutil.which("google-chrome")
        or Path.home().joinpath(".cache/ms-playwright").exists()
    )


@pytest.mark.browser
def test_ui_bench_playwright_e2e_fixture_repo(tmp_path: Path) -> None:
    if not has_viewer_v2_dist():
        pytest.skip("viewer/dist is absent")
    if not _chromium_available():
        pytest.skip("Chromium / Playwright not available on host")

    repo = tmp_path / "ui_fixture"
    (repo / "server").mkdir(parents=True)
    (repo / "server" / "package.json").write_text('{"name":"server"}', encoding="utf-8")
    (repo / "server" / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "import redis\n"
        "app = FastAPI()\n"
        "@app.get('/items')\n"
        "def items():\n"
        "    return redis.get('k')\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert (
        main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
        == EXIT_DELTA_DETECTED
    )
    key_data = {
        "visual_flows": [
            {"id": "items-flow", "entry": {"method": "GET", "path": "/items"}, "ends_at": "redis"}
        ]
    }
    res = run_ui_bench(repo, key_data=key_data, paint_budget_s=3.0)
    assert res["passed"] is True
    assert res["file_load"]["console_errors"] == []
    assert res["serve_load"]["console_errors"] == []
    assert res["file_load"]["overlap_count"] == 0
    assert res["serve_load"]["overlap_count"] == 0
    assert res["visual_flows"]["pass_rate"] >= 0.85
    assert res["tasks_passed"] == res["tasks_total"]
