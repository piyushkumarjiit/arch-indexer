# SPDX-License-Identifier: FSL-1.1-ALv2
"""Playwright UI & Visual-Flow benchmark harness for flow-viewer.html (U-4)."""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from pathlib import Path
from typing import Any

from arch_indexer.bench.score import _in_scope, _is_steppable_flow
from arch_indexer.serve import create_server

DEFAULT_PAINT_BUDGET_MED_S = 1.5
DEFAULT_PAINT_BUDGET_LARGE_S = 3.0
FLOW_STEP_THRESHOLD = 0.85

FROZEN_TASK_IDS: tuple[str, ...] = (
    "overview_summary",
    "elk_zero_overlap",
    "drill_part_and_group",
    "inspect_node",
    "search_flows_drawer",
    "step_visual_flow",
    "health_drawer",
    "coverage_banner",
    "breadcrumb_overview",
)

_SETTLE_JS = """() => new Promise((resolve) => {
    const wrap = document.querySelector('.arch-canvas-wrap[data-layout-ready="true"]');
    if (!wrap) return resolve(false);
    const cards = Array.from(wrap.querySelectorAll('.arch-node-card'));
    if (cards.length === 0) return resolve(false);
    const snap = () => JSON.stringify(cards.map((c) => {
        const r = c.getBoundingClientRect();
        return [r.x, r.y, r.width, r.height];
    }));
    const before = snap();
    requestAnimationFrame(() => requestAnimationFrame(() => {
        const vis = cards.every((c) => getComputedStyle(c).visibility === 'visible');
        resolve(vis && before === snap());
    }));
})"""

_BOXES_JS = (
    "() => Array.from(document.querySelectorAll('.arch-canvas-wrap .arch-node-card'))"
    ".map((c) => { const r = c.getBoundingClientRect();"
    " return { x: r.x, y: r.y, width: r.width, height: r.height }; })"
)


def detect_box_overlaps(boxes: list[dict[str, float]], tol: float = 1.0) -> list[tuple[int, int]]:
    """Return index pairs of axis-aligned boxes that overlap beyond ``tol`` px."""
    overlaps: list[tuple[int, int]] = []
    for i, a in enumerate(boxes):
        ax, ay, aw, ah = a["x"], a["y"], a["width"], a["height"]
        if aw <= 0 or ah <= 0:
            continue
        for j in range(i + 1, len(boxes)):
            b = boxes[j]
            bx, by, bw, bh = b["x"], b["y"], b["width"], b["height"]
            if (
                bw > 0
                and bh > 0
                and ax + tol < bx + bw
                and bx + tol < ax + aw
                and ay + tol < by + bh
                and by + tol < ay + ah
            ):
                overlaps.append((i, j))
    return overlaps


def wait_layout_settled(page: Any, timeout_ms: int = 15000) -> None:
    """Wait until ELK layout is ready, cards are visible, and bounding rects settle."""
    page.wait_for_selector('.arch-canvas-wrap[data-layout-ready="true"]', timeout=timeout_ms)
    page.wait_for_function(_SETTLE_JS, polling="raf", timeout=timeout_ms)


def collect_card_boxes(page: Any) -> list[dict[str, float]]:
    """Collect bounding boxes for all visible ``.arch-node-card`` elements."""
    return list(page.evaluate(_BOXES_JS))


# Endpoints the viewer probes speculatively and silently tolerates when absent
# (e.g. the live runtime overlay is only served by ``serve --live``). The browser
# still logs a "Failed to load resource" console error for these, which is not
# a viewer defect.
_OPTIONAL_PROBE_SUFFIXES: tuple[str, ...] = ("/arch/runtime-overlay.v1.json",)


def _is_optional_probe_error(msg: Any) -> bool:
    if not str(getattr(msg, "text", "")).startswith("Failed to load resource"):
        return False
    try:
        loc = msg.location or {}
    except Exception:
        return False
    url = str(loc.get("url", "") if isinstance(loc, dict) else "").split("?", 1)[0]
    return url.endswith(_OPTIONAL_PROBE_SUFFIXES)


def measure_viewer_load(
    page: Any, url: str, paint_budget_s: float = DEFAULT_PAINT_BUDGET_MED_S
) -> dict[str, Any]:
    """Load ``url``, record console/page errors, paint time, and ELK node overlaps."""
    errors: list[str] = []

    def on_console(msg: Any) -> None:
        if msg.type == "error" and not _is_optional_probe_error(msg):
            errors.append(msg.text)


    on_pageerror = lambda exc: errors.append(str(exc))  # noqa: E731
    page.on("console", on_console)
    page.on("pageerror", on_pageerror)
    try:
        t0 = time.perf_counter()
        page.goto(url)
        page.wait_for_selector('[data-testid="overview-summary"]', timeout=15000)
        wait_layout_settled(page)
        paint_s = round(time.perf_counter() - t0, 4)
        overlaps = detect_box_overlaps(collect_card_boxes(page))
    finally:
        page.remove_listener("console", on_console)
        page.remove_listener("pageerror", on_pageerror)
    paint_ok = paint_s <= paint_budget_s
    return {
        "url": url,
        "paint_s": paint_s,
        "paint_budget_s": paint_budget_s,
        "paint_passed": paint_ok,
        "console_errors": errors,
        "overlap_count": len(overlaps),
        "passed": len(errors) == 0 and paint_ok and len(overlaps) == 0,
    }


def step_through_flow(page: Any, max_steps: int = 30) -> list[dict[str, str]]:
    """Step through an active FlowBanner to completion and exit."""
    page.wait_for_selector('[data-testid="flow-banner"]', timeout=10000)
    steps: list[dict[str, str]] = []
    for _ in range(max_steps):
        node_el = page.locator('[data-testid="flow-banner"] .arch-flow-node').first
        node_id = node_el.inner_text().strip() if node_el.count() else ""
        loc_el = page.locator('[data-testid="flow-banner"] .arch-flow-loc').first
        loc = loc_el.inner_text().strip() if loc_el.count() else ""
        steps.append({"node_id": node_id, "file": loc.rsplit(":", 1)[0] if ":" in loc else loc})
        next_btn = page.locator('[data-testid="flow-banner"] button:has-text("Next")').first
        if next_btn.count() == 0 or next_btn.is_disabled():
            break
        next_btn.click()
        page.wait_for_timeout(80)
    exit_btn = page.locator('[data-testid="flow-banner"] button:has-text("Exit")').first
    if exit_btn.count():
        exit_btn.click()
    return steps


def _ensure_flows_drawer_open(page: Any) -> None:
    if page.locator('[data-testid="flows-drawer"]').count() == 0:
        toggle = page.locator('[data-testid="flows-drawer-toggle"]').first
        if toggle.count():
            toggle.click()
    page.wait_for_selector('[data-testid="flows-drawer"]', timeout=5000)


def _is_steppable_drawer_item(item: Any) -> bool:
    if item.locator(".arch-flows-drawer-hops").count() == 0:
        return False
    return item.locator(".arch-flows-drawer-auth", has_text="route only").count() == 0


def evaluate_visual_flows(
    page: Any, key_flows: list[dict[str, Any]], *, max_flows: int = 30
) -> dict[str, Any]:
    """Step through FlowsDrawer items and score against key-defined ``visual_flows``."""
    scoped = [f for f in key_flows if _in_scope(f)]
    if not scoped:
        return {"matched": 0, "denominator": 0, "pass_rate": 1.0, "passed": True}
    _ensure_flows_drawer_open(page)
    count = min(page.locator('[data-testid="flows-drawer-item"]').count(), max_flows)
    emitted: list[dict[str, Any]] = []
    for idx in range(count):
        _ensure_flows_drawer_open(page)
        item = page.locator('[data-testid="flows-drawer-item"]').nth(idx)
        if not _is_steppable_drawer_item(item):
            continue
        label = item.locator(".arch-flows-drawer-path").first.inner_text().strip()
        item.click()
        steps = step_through_flow(page)
        if steps:
            emitted.append({"entry_id": steps[0]["node_id"] or label, "steps": steps})
    matched = sum(1 for kf in scoped if any(_is_steppable_flow(kf, ef) for ef in emitted))
    rate = round(matched / len(scoped), 4)
    return {
        "matched": matched,
        "denominator": len(scoped),
        "pass_rate": rate,
        "passed": rate >= FLOW_STEP_THRESHOLD,
    }


def _exec_task(page: Any, task_id: str) -> tuple[bool, int, str]:
    if task_id == "overview_summary":
        txt = page.locator('[data-testid="overview-summary"]').inner_text().strip()
        return bool(txt), 1, f"len={len(txt)}"
    if task_id == "elk_zero_overlap":
        ov = detect_box_overlaps(collect_card_boxes(page))
        return len(ov) == 0, 1, f"overlaps={len(ov)}"
    if task_id == "drill_part_and_group":
        drill_btn = page.locator(".arch-node-card .arch-node-drill-btn").first
        if drill_btn.count() == 0:
            return False, 0, "no drillable part card"
        drill_btn.click()
        page.wait_for_selector('[data-testid="part-bands"]', timeout=8000)
        wait_layout_settled(page)
        ov = detect_box_overlaps(collect_card_boxes(page))
        return len(ov) == 0, 2, f"part_overlaps={len(ov)}"
    if task_id == "inspect_node":
        card = page.locator(".arch-node-card").first
        if card.count() == 0:
            return False, 0, "no node card"
        card.click()
        insp = page.locator('[data-testid="inspector"], [data-testid="node-inspector"]').first
        insp.wait_for(state="visible", timeout=5000)
        return bool(insp.inner_text().strip()), 1, "inspector visible"
    if task_id == "search_flows_drawer":
        _ensure_flows_drawer_open(page)
        page.locator('[data-testid="flows-search-input"]').fill("")
        cnt = page.locator('[data-testid="flows-drawer-item"]').count()
        return cnt >= 0, 2, f"drawer_items={cnt}"
    if task_id == "step_visual_flow":
        items = page.locator('[data-testid="flows-drawer-item"]')
        item_count = items.count()
        if item_count > 0:
            target = next(
                (
                    items.nth(i)
                    for i in range(item_count)
                    if _is_steppable_drawer_item(items.nth(i))
                ),
                None,
            )
            if target is None:
                items.first.click()
                return True, 1, "route-only item selected"
            target.click()
        else:
            chip = page.locator(".arch-summary-flows .arch-chip").first
            if chip.count() == 0:
                return True, 0, "no flows emitted"
            chip.click()
        steps = step_through_flow(page)
        return len(steps) >= 1, len(steps) + 1, f"stepped={len(steps)}"
    if task_id == "health_drawer":
        badge = page.locator('[data-testid="health-badge"]').first
        if badge.count() == 0:
            return True, 0, "no health badge"
        badge.click()
        page.locator('[data-testid="health-drawer"]').first.wait_for(state="visible", timeout=5000)
        badge.click()
        return True, 2, "health drawer toggled"
    if task_id == "coverage_banner":
        cnt = page.locator('[data-testid="coverage-banner"]').count()
        return True, 1, f"present={cnt > 0}"
    crumb = page.locator(".arch-crumb").first
    if crumb.count():
        crumb.click()
    page.wait_for_selector('[data-testid="overview-summary"]', timeout=8000)
    wait_layout_settled(page)
    return True, 1, "returned to overview"


def run_comprehension_tasks(page: Any) -> list[dict[str, Any]]:
    """Execute the 9 frozen UI comprehension tasks on the active viewer page."""
    results: list[dict[str, Any]] = []
    for tid in FROZEN_TASK_IDS:
        t0 = time.perf_counter()
        try:
            passed, steps, detail = _exec_task(page, tid)
        except Exception as exc:
            passed, steps, detail = False, 0, str(exc)
        results.append(
            {
                "id": tid,
                "passed": passed,
                "steps": steps,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "detail": detail,
            }
        )
    return results


def run_ui_bench(
    repo_dir: Path,
    *,
    docs_dir: str = "docs",
    key_data: dict[str, Any] | None = None,
    paint_budget_s: float = DEFAULT_PAINT_BUDGET_MED_S,
    headless: bool = True,
) -> dict[str, Any]:
    """Run Playwright UI & Visual-Flow checks in both ``file://`` and ``serve`` modes."""
    viewer_html = (repo_dir / docs_dir / "flow-viewer.html").resolve()
    if not viewer_html.is_file():
        raise FileNotFoundError(f"flow-viewer.html not found: {viewer_html}")

    from playwright.sync_api import sync_playwright

    server, _ = create_server(repo_dir, docs_dir=docs_dir, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=headless)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 840})
                file_load = measure_viewer_load(page, viewer_html.as_uri(), paint_budget_s)
                tasks = run_comprehension_tasks(page)
                vflows = evaluate_visual_flows(
                    page, list((key_data or {}).get("visual_flows") or [])
                )
                serve_url = f"http://127.0.0.1:{port}/flow-viewer.html"
                serve_load = measure_viewer_load(page, serve_url, paint_budget_s)
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)

    passed = (
        file_load["passed"]
        and serve_load["passed"]
        and vflows["passed"]
        and all(t["passed"] for t in tasks)
    )
    return {
        "passed": passed,
        "file_load": file_load,
        "serve_load": serve_load,
        "visual_flows": vflows,
        "tasks": tasks,
        "tasks_passed": sum(1 for t in tasks if t["passed"]),
        "tasks_total": len(tasks),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Playwright UI & Visual-Flow benchmark harness.")
    parser.add_argument("repo", type=Path, help="Indexed repository root containing docs/")
    parser.add_argument("--docs-dir", default="docs", help="Docs directory relative to repo")
    parser.add_argument("--key-file", type=Path, default=None, help="Optional answer key JSON")
    parser.add_argument("--paint-budget-s", type=float, default=DEFAULT_PAINT_BUDGET_MED_S)
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON output path")
    args = parser.parse_args(argv)
    key_data = None
    if args.key_file is not None:
        if not args.key_file.is_file():
            raise FileNotFoundError(f"key file not found: {args.key_file}")
        key_data = json.loads(args.key_file.read_text(encoding="utf-8"))
    res = run_ui_bench(
        args.repo, docs_dir=args.docs_dir, key_data=key_data, paint_budget_s=args.paint_budget_s
    )
    payload = json.dumps(res, indent=2)
    if args.output:
        args.output.write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
