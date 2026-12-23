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
    detect_box_overlaps,
    evaluate_visual_flows,
    measure_viewer_load,
    run_ui_bench,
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


def test_evaluate_visual_flows_threshold_and_empty() -> None:
    page = MagicMock()
    assert evaluate_visual_flows(page, [])["passed"] is True

    item_loc = MagicMock()
    item_loc.count.return_value = 1
    item_loc.nth.return_value = item_loc
    item_loc.locator.return_value.first.inner_text.return_value = "GET /items"

    drawer_loc = MagicMock()
    drawer_loc.count.return_value = 1
    banner_loc = MagicMock()
    banner_loc.count.return_value = 1

    def locator_dispatch(sel: str) -> MagicMock:
        if "flows-drawer-item" in sel:
            return item_loc
        if "flows-drawer" in sel:
            return drawer_loc
        if "flow-banner" in sel:
            return banner_loc
        return MagicMock()

    page.locator.side_effect = locator_dispatch
    steps = [{"node_id": "GET /items", "file": "app.py"}, {"node_id": "redis", "file": "app.py"}]
    key_flows = [{"id": "f1", "entry": "GET /items", "ends_at": "redis"}]
    with patch("arch_indexer.bench.ui_bench.step_through_flow", return_value=steps):
        res = evaluate_visual_flows(page, key_flows)
    assert res["matched"] == 1
    assert res["denominator"] == 1
    assert res["passed"] is True

    miss_flows = [
        {"id": "f1", "entry": "GET /items", "ends_at": "redis"},
        {"id": "f2", "entry": "POST /other", "ends_at": "postgres"},
    ]
    with patch("arch_indexer.bench.ui_bench.step_through_flow", return_value=steps):
        miss = evaluate_visual_flows(page, miss_flows)
    assert miss["matched"] == 1
    assert miss["pass_rate"] == 0.5
    assert miss["passed"] is False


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
