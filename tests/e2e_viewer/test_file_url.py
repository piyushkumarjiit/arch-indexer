# SPDX-License-Identifier: FSL-1.1-ALv2
"""Headless Chromium file:// end-to-end test for flow-viewer.html (spec §6.3, §10.1)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from arch_indexer.cli import EXIT_DELTA_DETECTED, main
from arch_indexer.viewer import has_viewer_v2_dist

pytestmark = pytest.mark.browser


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


def wait_layout_settled(page) -> None:
    """Wait until the async layout is applied, measured, and fit to the viewport.

    ``data-layout-ready`` only reports that the ELK result arrived. React Flow keeps
    each card ``visibility: hidden`` until its ResizeObserver has measured it, and
    ``fitView`` pans/zooms in a requestAnimationFrame after the layout render. Reading
    or clicking before both settle yields blank ``inner_text`` or stale coordinates,
    which is flaky on slow CI runners.
    """
    page.wait_for_selector('.arch-canvas-wrap[data-layout-ready="true"]')
    page.wait_for_function(
        """() => new Promise((resolve) => {
            const wrap = document.querySelector('.arch-canvas-wrap[data-layout-ready="true"]');
            if (!wrap) return resolve(false);
            const cards = Array.from(wrap.querySelectorAll('.arch-node-card'));
            if (cards.length === 0) return resolve(false);
            const snapshot = () => cards.map((card) => {
                const rect = card.getBoundingClientRect();
                return [rect.x, rect.y, rect.width, rect.height];
            });
            const before = JSON.stringify(snapshot());
            requestAnimationFrame(() => requestAnimationFrame(() => {
                const visible = cards.every(
                    (card) => getComputedStyle(card).visibility === 'visible'
                );
                resolve(visible && before === JSON.stringify(snapshot()));
            }));
        })""",
        polling="raf",
    )


def test_file_url_viewer_drilldown_and_zero_console_errors(tmp_path: Path) -> None:
    if not has_viewer_v2_dist():
        pytest.skip("viewer/dist is absent")
    if not _chromium_available():
        pytest.skip("Chromium / Playwright not available on host")

    from playwright.sync_api import sync_playwright

    repo = tmp_path / "demo"
    (repo / "server").mkdir(parents=True)
    (repo / "server" / "package.json").write_text(
        '{"scripts":{"start":"node app.js"}}', encoding="utf-8"
    )
    (repo / "server" / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "import redis\n"
        "app = FastAPI()\n"
        "def helper():\n"
        "    return redis.get('k')\n"
        "@app.get('/items')\n"
        "def items():\n"
        "    return helper()\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert (
        main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
        == EXIT_DELTA_DETECTED
    )

    viewer_uri = (repo / "docs" / "flow-viewer.html").resolve().as_uri()
    console_errors: list[str] = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page()
        page.on(
            "console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None
        )
        page.on("pageerror", lambda exc: console_errors.append(str(exc)))
        page.goto(viewer_uri)
        page.wait_for_selector('[data-testid="overview-summary"]')

        def double_click(locator) -> None:
            # Human-paced double click: the first click selects the node and re-renders it,
            # so two synthetic clicks with no gap in between never form a dblclick.
            box = locator.bounding_box()
            assert box is not None
            point = (box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
            page.mouse.move(*point)
            page.mouse.down()
            page.mouse.up()
            page.wait_for_timeout(120)
            page.mouse.down(click_count=2)
            page.mouse.up(click_count=2)

        wait_layout_settled(page)

        # Drill overview -> part -> group -> file -> symbol and back
        double_click(page.locator(".arch-node-card.kind-service").first)
        page.wait_for_selector('[data-testid="part-bands"]')
        wait_layout_settled(page)
        double_click(page.locator(".arch-node-card.kind-group").first)
        page.wait_for_selector('[data-testid="view-group:mod:server:all"]')
        wait_layout_settled(page)
        double_click(page.locator(".arch-node-card.kind-file").first)
        page.wait_for_selector(".arch-node-card")
        wait_layout_settled(page)
        double_click(page.locator(".arch-node-card.kind-entrypoint").first)
        page.wait_for_selector(".arch-crumb")
        page.locator(".arch-crumb").first.click()
        page.wait_for_selector('[data-testid="overview-summary"]')
        wait_layout_settled(page)

        # Play one flow
        page.locator(".arch-summary-flows .arch-chip").first.click()
        page.wait_for_selector('[data-testid="flow-banner"]')
        browser.close()

    assert console_errors == []


def test_multipart_overview_viewport_fit_and_card_click_drilldown(tmp_path: Path) -> None:
    """CI_Platform-shaped multi-part smoke: viewport fit, non-blank cards, no shift on click."""
    if not has_viewer_v2_dist():
        pytest.skip("viewer/dist is absent")
    if not _chromium_available():
        pytest.skip("Chromium / Playwright not available on host")

    from playwright.sync_api import sync_playwright

    repo = tmp_path / "ci_shaped"
    (repo / "api").mkdir(parents=True)
    (repo / "pipeline").mkdir(parents=True)
    (repo / "web" / "src" / "api").mkdir(parents=True)
    (repo / "web" / "package.json").write_text('{"name":"web"}', encoding="utf-8")
    (repo / "api" / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "from pipeline.address import standardize\n"
        "app = FastAPI()\n"
        "@app.get('/healthz')\n"
        "def healthz():\n"
        "    return {'ok': True}\n"
        "@app.post('/jobs/submit')\n"
        "def submit_job():\n"
        "    return standardize('123 main')\n"
        "@app.get('/jobs/{manifest_id}')\n"
        "def get_job(manifest_id: str):\n"
        "    return {'id': manifest_id}\n",
        encoding="utf-8",
    )
    (repo / "pipeline" / "address.py").write_text(
        "def standardize(addr: str) -> str:\n    return addr.strip().upper()\n",
        encoding="utf-8",
    )
    (repo / "web" / "src" / "api" / "client.ts").write_text(
        "export async function submitJob(url: string) {\n  return fetch(url);\n}\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    assert (
        main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
        == EXIT_DELTA_DETECTED
    )

    viewer_uri = (repo / "docs" / "flow-viewer.html").resolve().as_uri()
    errors: list[str] = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1180, "height": 800})
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.goto(viewer_uri)
        page.wait_for_selector('[data-testid="overview-summary"]')
        wait_layout_settled(page)

        # Overview fits viewport without page scrollbars and all cards fit inside canvas wrap
        doc_dims = page.evaluate(
            "() => ({"
            "sw: document.documentElement.scrollWidth, "
            "cw: document.documentElement.clientWidth, "
            "sh: document.documentElement.scrollHeight, "
            "ch: document.documentElement.clientHeight"
            "})"
        )
        assert doc_dims["sw"] <= doc_dims["cw"]
        assert doc_dims["sh"] <= doc_dims["ch"]

        wrap_box = page.locator(".arch-canvas-wrap").bounding_box()
        assert wrap_box is not None
        cards = page.locator(".arch-node-card")
        card_count = cards.count()
        assert card_count >= 2
        for i in range(card_count):
            card = cards.nth(i)
            assert card.inner_text().strip() != ""
            cbox = card.bounding_box()
            assert cbox is not None
            assert cbox["x"] >= wrap_box["x"] - 2
            assert cbox["y"] >= wrap_box["y"] - 2
            assert cbox["x"] + cbox["width"] <= wrap_box["x"] + wrap_box["width"] + 2
            assert cbox["y"] + cbox["height"] <= wrap_box["y"] + wrap_box["height"] + 2

        # Clicking a card opens Inspector without shifting the canvas vertically, so dblclick hits.
        # The Inspector narrows the shell by 340px; the summary bar must not grow taller.
        summary = page.locator('[data-testid="overview-summary"]')
        summary_box_before = summary.bounding_box()
        assert summary_box_before is not None
        first_part = page.locator('[data-testid="rf__node-part:api"]')
        box_before = first_part.bounding_box()
        assert box_before is not None
        pt = (box_before["x"] + box_before["width"] / 2, box_before["y"] + box_before["height"] / 2)
        page.mouse.move(*pt)
        page.mouse.down()
        page.mouse.up()
        page.wait_for_timeout(120)
        assert page.locator('[data-testid="inspector"]').count() == 1
        summary_box_after = summary.bounding_box()
        assert summary_box_after is not None
        assert abs(summary_box_after["height"] - summary_box_before["height"]) < 1.0
        box_after = first_part.bounding_box()
        assert box_after is not None
        assert abs(box_after["y"] - box_before["y"]) < 1.0

        page.mouse.down(click_count=2)
        page.mouse.up(click_count=2)
        page.wait_for_selector('[data-testid="part-bands"]')
        wait_layout_settled(page)

        part_cards = page.locator(".arch-node-card")
        assert part_cards.count() >= 1
        for i in range(part_cards.count()):
            assert part_cards.nth(i).inner_text().strip() != ""

        browser.close()

    assert errors == []


def test_file_url_health_panel_drawer_jump_and_copy(tmp_path: Path) -> None:
    if not has_viewer_v2_dist():
        pytest.skip("viewer/dist is absent")
    if not _chromium_available():
        pytest.skip("Chromium / Playwright not available on host")

    from playwright.sync_api import expect, sync_playwright

    repo = tmp_path / "health_demo"
    (repo / "server").mkdir(parents=True)
    token = "sk" + "-" + "demo" * 6
    (repo / "server" / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        f"API_TOKEN = {token!r}\n"
        "@app.post('/items')\n"
        "def create_item():\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert (
        main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
        == EXIT_DELTA_DETECTED
    )

    viewer_uri = (repo / "docs" / "flow-viewer.html").resolve().as_uri()
    errors: list[str] = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page()
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.goto(viewer_uri)
        page.wait_for_selector('[data-testid="health-badge"]')
        assert int(page.locator('[data-testid="health-badge-count"]').inner_text()) >= 1
        page.locator('[data-testid="health-badge"]').click()
        page.wait_for_selector('[data-testid="health-drawer"]')
        for grp in (
            "unprotected_mutating_routes",
            "dead_fe_routes",
            "unwired_handlers",
            "potential_secrets",
            "sccs",
        ):
            assert page.locator(f'[data-testid="health-group-{grp}"]').count() == 1
        page.locator(".arch-health-copy").first.click()
        expect(page.locator(".arch-health-copy").first).to_have_text("Copied")
        page.locator(".arch-health-jump").first.click()
        page.wait_for_selector('[data-testid="health-drawer"]', state="detached")
        browser.close()
    assert errors == []


def test_file_url_coverage_banner_non_blocking(tmp_path: Path) -> None:
    if not has_viewer_v2_dist():
        pytest.skip("viewer/dist is absent")
    if not _chromium_available():
        pytest.skip("Chromium / Playwright not available on host")

    import json

    from playwright.sync_api import sync_playwright

    from arch_indexer.core.bundle import export_bundle
    from arch_indexer.core.config import RepoCachePaths
    from arch_indexer.core.store import IndexStore
    from arch_indexer.viewer.renderer import render_viewer_v2

    repo = tmp_path / "cov_demo"
    (repo / "web").mkdir(parents=True)
    (repo / "web" / "app.ts").write_text("export const x = 1;\n", encoding="utf-8")
    cache = tmp_path / "cache"
    assert (
        main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
        == EXIT_DELTA_DETECTED
    )
    graph_path = repo / "docs" / "graph.json"
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    graph["coverage_diagnostics"] = [
        {"unit_id": "mod:web", "reason": "unsupported_framework", "framework": "sveltekit"},
        {
            "unit_id": "typescript:root",
            "reason": "file_scan_skipped",
            "file": "web/vendor.js",
            "size_bytes": 2048,
        },
        {"unit_id": "repo", "reason": "low_route_coverage", "framework": "fastapi"},
    ]
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db
    with IndexStore(index_db, read_only=True) as store:
        bundle_result = export_bundle(repo, repo / "docs", graph, store=store)
    # export_bundle only writes docs/arch/; the file:// viewer reads the overview embedded
    # in flow-viewer.html, so re-render it from the fresh overview (as graph.py does).
    (repo / "docs" / "flow-viewer.html").write_text(
        render_viewer_v2(bundle_result["overview"]), encoding="utf-8"
    )

    viewer_uri = (repo / "docs" / "flow-viewer.html").resolve().as_uri()
    errors: list[str] = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1180, "height": 800})
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.goto(viewer_uri)
        page.wait_for_selector('[data-testid="coverage-banner"]')
        assert (
            "1 unsupported framework"
            in page.locator('[data-testid="coverage-summary"]').inner_text()
        )
        canvas_box = page.locator(".arch-canvas-wrap").bounding_box()
        assert canvas_box is not None and canvas_box["height"] > 200
        page.locator('[data-testid="coverage-toggle-btn"]').click()
        page.wait_for_selector('[data-testid="coverage-details"]')
        assert page.locator(".arch-coverage-unit-label").inner_text() == "repo"
        page.locator("button.arch-coverage-unit-btn").first.click()
        page.locator('[data-testid="coverage-collapse-btn"]').click()
        page.wait_for_selector('[data-testid="coverage-pill"]')
        browser.close()

    assert errors == []


def test_file_url_trace_exception_frame_jump(tmp_path: Path) -> None:
    if not has_viewer_v2_dist() or not _chromium_available():
        pytest.skip("viewer/dist or Chromium / Playwright not available")
    import json

    from playwright.sync_api import sync_playwright

    repo = tmp_path / "trace_jump_demo"
    (repo / "server").mkdir(parents=True)
    (repo / "server" / "app.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n"
        "def validate_item():\n    raise ValueError('bad')\n"
        "@app.post('/items')\ndef create_item():\n    return validate_item()\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert (
        main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
        == EXIT_DELTA_DETECTED
    )
    overlay_path = tmp_path / "runtime-overlay.v1.json"
    frame = {"file": "server/app.py", "line": 3, "fqname": "server.app.validate_item"}
    overlay = {
        "schema_version": "1",
        "source": {"kind": "otlp-json", "uri_redacted": "local", "service_names": ["api"]},
        "captured_at": "2026-12-23T00:00:00Z",
        "static_commit": "",
        "node_metrics": {},
        "edge_metrics": {},
        "traces": [
            {
                "trace_id": "tr-e2e-1",
                "root_node_id": "ep:POST:/items",
                "spans": [
                    {
                        "span_id": "sp-1",
                        "parent_id": None,
                        "node_id": "ep:POST:/items",
                        "name": "POST /items",
                        "start_ns": 1000,
                        "dur_ns": 5000000,
                        "status": "ERROR",
                        "match_tier": "code",
                        "exception_type": "ValueError",
                        "error_frames": [frame],
                    }
                ],
            }
        ],
        "unmatched": {"span_count": 0, "top_names": []},
    }
    overlay_path.write_text(json.dumps(overlay), encoding="utf-8")

    errors: list[str] = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 800})
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.goto((repo / "docs" / "flow-viewer.html").resolve().as_uri())
        page.wait_for_selector('[data-testid="runtime-file-input"]', state="attached")
        page.locator('[data-testid="runtime-file-input"]').set_input_files(str(overlay_path))
        page.wait_for_selector('[data-testid="live-errors-pill"]')
        page.locator('[data-testid="live-errors-pill"]').click()
        page.locator('[data-testid="live-errors-item"]').first.click()
        page.wait_for_selector('[data-testid="trace-replay-frame"]')
        page.locator('[data-testid="trace-replay-frame"]').first.click()
        page.wait_for_selector('[data-testid="inspector-focused-frame"]')
        assert (
            "server/app.py:3"
            in page.locator('[data-testid="inspector-focused-frame"]').inner_text()
        )
        browser.close()
    assert errors == []
