"""Tests for Viewer v2 polish (P3-05): dist bundle, payload embedding, and JS syntax."""

from __future__ import annotations

import importlib.resources
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from arch_indexer.viewer.renderer import render_viewer_v2


def _sample_overview() -> dict[str, Any]:
    return {
        "schema_version": "2.0",
        "repo_name": "acp-polish-test",
        "generated_at_commit": None,
        "include_tests": False,
        "tier_summary": {
            "scip_files": 4,
            "treesitter_files": 0,
            "total_files": 4,
            "excluded_test_files": 0,
            "tier2_modules": [],
        },
        "parts": [
            {
                "id": "part:api",
                "name": "api",
                "kind": "service",
                "root": "api",
                "group_ids": ["mod:api"],
                "counts": {"files": 2, "loc": 40, "entrypoints": 1, "symbols": 3},
                "evidence": [{"file": "api/app.py", "line": 1, "source": "scip"}],
            },
            {
                "id": "part:worker",
                "name": "worker",
                "kind": "worker",
                "root": "worker",
                "group_ids": ["mod:worker"],
                "counts": {"files": 2, "loc": 30, "entrypoints": 0, "symbols": 2},
                "evidence": [{"file": "worker/jobs.py", "line": 1, "source": "scip"}],
            },
        ],
        "groups": [
            {
                "id": "mod:api",
                "name": "api",
                "part_id": "part:api",
                "path": "api",
                "language": "python",
                "tier": "scip",
                "counts": {"files": 2, "symbols": 3},
            },
            {
                "id": "mod:worker",
                "name": "worker",
                "part_id": "part:worker",
                "path": "worker",
                "language": "python",
                "tier": "scip",
                "counts": {"files": 2, "symbols": 2},
            },
        ],
        "boundaries": [
            {
                "id": "ext:stripe",
                "boundary": "sink",
                "kind": "external",
                "label": "Stripe",
                "rule_id": "ext:stripe",
                "confidence": "exact",
                "evidence": [{"file": "worker/jobs.py", "line": 10, "source": "scip"}],
            }
        ],
        "edges": [
            {
                "source": "part:api",
                "target": "part:worker",
                "kinds": {"calls": 1},
                "confidence": "ambiguous",
                "evidence_sample": [{"file": "api/app.py", "line": 12, "source": "tree-sitter"}],
            }
        ],
        "flow_index": [
            {
                "id": "flow-ds",
                "entry_id": "ep:POST:/orders",
                "part_id": "part:api",
                "step_count": 3,
                "ends_at": "ds:postgres",
                "end_reason": "boundary",
            },
            {
                "id": "flow-ext",
                "entry_id": "ep:POST:/pay",
                "part_id": "part:worker",
                "step_count": 2,
                "ends_at": "ext:stripe",
                "end_reason": "boundary",
            },
        ],
        "delta": {"changed_files": [], "new_files": []},
        "chunks": {},
    }


def test_render_viewer_v2_embeds_polish_payload_and_dist_features() -> None:
    overview = _sample_overview()
    html = render_viewer_v2(overview)

    match = re.search(
        r'<script id="arch-overview-data" type="application/json">(.*?)</script>',
        html,
        re.DOTALL,
    )
    assert match is not None
    embedded = json.loads(match.group(1))
    assert embedded["edges"][0]["confidence"] == "ambiguous"
    assert embedded["edges"][0]["target"] == "part:worker"
    assert [f["ends_at"] for f in embedded["flow_index"]] == ["ds:postgres", "ext:stripe"]

    # Rebuilt dist bundle contains the P3-05 polish features.
    assert "Cross-part callees" in html
    assert "arch-badge--ambiguous" in html
    assert "ambiguous-node-badge" in html


def test_dist_app_js_valid_syntax() -> None:
    node = shutil.which("node")
    if node is None:
        return
    dist = importlib.resources.files("arch_indexer.viewer.dist")
    app_js_path = Path(str(dist.joinpath("app.js")))
    proc = subprocess.run([node, "--check", str(app_js_path)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
