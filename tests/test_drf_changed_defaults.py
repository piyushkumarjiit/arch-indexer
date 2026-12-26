"""Regression tests for DRF 3a changed defaults and descriptor mutations (cases #16, #22, #23)."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_drf_login import FILES, SETTINGS, _index, _write


@pytest.mark.parametrize(
    ("desc_body", "expected"),
    [
        (
            "from rest_framework.permissions import AllowAny\n"
            "class Desc:\n"
            "    def __set_name__(self, owner, name):\n"
            "        owner.permission_classes = [AllowAny]\n",
            "not_determined",
        ),
        (
            "class Desc:\n    def __set_name__(self, owner, name):\n        owner.label = name\n",
            "protected",
        ),
    ],
    ids=["set_name_opens_view", "set_name_harmless_control"],
)
def test_descriptor_set_name_mutation(tmp_path: Path, desc_body: str, expected: str) -> None:
    files = dict(FILES)
    files["shop/desc.py"] = desc_body
    files["shop/views.py"] += (
        "\nfrom shop.desc import Desc\nclass DescriptorView(Base):\n    _d = Desc()\n"
    )
    files["shop/urls.py"] += (
        "\nurlpatterns.append(path('Descriptor/', views.DescriptorView.as_view()))\n"
    )
    _write(tmp_path / "repo", files)
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Descriptor/", "GET"][0] == expected


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ('k = "DEFAULT_PERMISSION_CLASSES"\nREST_FRAMEWORK.get(k).clear()', "not_determined"),
        ('REST_FRAMEWORK.get("PAGE_SIZE")', "protected"),
        ("for v in REST_FRAMEWORK.values():\n    v.clear()", "not_determined"),
        ('REST_FRAMEWORK.get("DEFAULT_VERSIONING_CLASS")', "protected"),
        ("for k, v in REST_FRAMEWORK.items():\n    v.clear()", "not_determined"),
        ('PAGE = REST_FRAMEWORK.get("PAGE_SIZE", 20)', "protected"),
    ],
    ids=[
        "settings_get_var",
        "settings_get_other_literal_control",
        "settings_values_clear",
        "settings_get_versioning_control",
        "settings_items_clear",
        "settings_get_page_size_default_control",
    ],
)
def test_settings_get_values_items(tmp_path: Path, extra: str, expected: str) -> None:
    files = {**FILES, "shop/settings.py": f"{SETTINGS}\n{extra}\n"}
    _write(tmp_path / "repo", files)
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Default/", "GET"][0] == expected
