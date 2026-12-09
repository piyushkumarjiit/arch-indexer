# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for [style] configuration parsing in core/rule_engine.py."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from arch_indexer.checks.style import run_check_style
from arch_indexer.core.rule_engine import load_rule_overrides


def test_defaults_and_describe_allow_jargon_merge(tmp_path: Path) -> None:
    so = load_rule_overrides(tmp_path).style_options
    assert (so.gate, so.min_units, so.allow_terms) == ("advisory", 20, ())
    assert (so.length.descriptive_target, so.length.descriptive_outlier) == (25, 50)
    assert (so.length.procedural_target, so.length.procedural_outlier) == (20, 35)
    (tmp_path / ".arch-indexer.toml").write_text(
        '[describe]\nallow_jargon = ["ORM", "rpc"]\n', encoding="utf-8"
    )
    assert load_rule_overrides(tmp_path).style_options.allow_terms == ("orm", "rpc")


def test_full_style_config_parsing(tmp_path: Path) -> None:
    (tmp_path / ".arch-indexer.toml").write_text(
        '[describe]\nallow_jargon = ["orm"]\n'
        '[style]\ngate = "error"\nmin_units = 15\nallow_terms = ["ORM", "pipeline"]\n'
        'allow_acronyms = ["SCIP"]\n[style.length]\ndescriptive_target = 28\n'
        "descriptive_outlier = 55\nprocedural_target = 18\nprocedural_outlier = 30\n"
        '[style.max_pct]\n"STYLE-01" = 40\n"STYLE-12" = "report"\n'
        '[style.glossary]\n"work packet" = "Bounded doc task."\n'
        '[[style.vocabulary]]\npreferred = "tenant"\nbanned = ["customer org"]\nscope = "all"\n',
        encoding="utf-8",
    )
    so = load_rule_overrides(tmp_path).style_options
    assert (so.gate, so.min_units, so.allow_terms, so.allow_acronyms) == (
        "error",
        15,
        ("orm", "pipeline"),
        ("SCIP",),
    )
    assert (so.length.descriptive_target, so.length.procedural_outlier) == (28, 30)
    assert so.max_pct == {"STYLE-01": 40, "STYLE-12": "report"}
    assert so.glossary == {"work packet": "Bounded doc task."}
    assert len(so.vocabulary) == 1 and so.vocabulary[0].preferred == "tenant"


@pytest.mark.parametrize(
    "toml_text",
    [
        "[style]\nunknown_key = 1\n",
        '[style.max_pct]\n"STYLE-01" = 150\n',
        '[style.max_pct]\n"STYLE-99" = 10\n',
        '[style]\ngate = "strict"\n',
        "[style]\nmin_units = 0\n",
        "[style.length]\ndescriptive_target = 30\ndescriptive_outlier = 20\n",
    ],
)
def test_invalid_style_config_raises_and_exits_1(tmp_path: Path, toml_text: str) -> None:
    (tmp_path / ".arch-indexer.toml").write_text(toml_text, encoding="utf-8")
    with pytest.raises(ValueError):
        load_rule_overrides(tmp_path)
    err = io.StringIO()
    assert run_check_style(tmp_path, err=err) == 1 and "Error:" in err.getvalue()
