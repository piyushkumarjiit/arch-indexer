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


@pytest.mark.parametrize(
    ("settings_py", "expected"),
    [
        (
            'if not DEBUG:\n    REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": '
            '["rest_framework.permissions.IsAuthenticated"]}\n',
            "not_determined",
        ),
        (
            'def _setup():\n    REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": '
            '["rest_framework.permissions.IsAuthenticated"]}\n',
            "not_determined",
        ),
        (
            f"{SETTINGS}\nif not DEBUG:\n"
            '    REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"] = []\n',
            "not_determined",
        ),
        (
            f'{SETTINGS}\nkind = "PERMISSION"\nREST_FRAMEWORK[f"DEFAULT_{{kind}}_CLASSES"] = []\n',
            "not_determined",
        ),
        (
            f'{SETTINGS}\nkind = "PERMISSION"\n'
            'REST_FRAMEWORK.get(f"DEFAULT_{kind}_CLASSES").clear()\n',
            "not_determined",
        ),
        (
            'kind = "PERMISSION"\nREST_FRAMEWORK = {\n'
            '    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],\n'
            '    f"DEFAULT_{kind}_CLASSES": [],\n'
            "}\n",
            "not_determined",
        ),
        (
            f'{SETTINGS}\nREST_FRAMEWORK[r"DEFAULT_PERMISSION_CLASSES"] = []\n',
            "not_determined",
        ),
        (
            'REST_FRAMEWORK = {r"DEFAULT_PERMISSION_CLASSES": '
            '["rest_framework.permissions.IsAuthenticated"]}\n',
            "protected",
        ),
    ],
    ids=[
        "conditional_dict_assignment",
        "function_dict_assignment",
        "conditional_subscript_assignment",
        "fstring_subscript_clear",
        "fstring_get_clear",
        "fstring_dict_key",
        "raw_string_subscript_clear",
        "raw_string_dict_protected",
    ],
)
def test_settings_conditionals_and_string_keys(
    tmp_path: Path, settings_py: str, expected: str
) -> None:
    files = {**FILES, "shop/settings.py": settings_py}
    _write(tmp_path / "repo", files)
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Default/", "GET"][0] == expected


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            "    from rest_framework.permissions import AllowAny as IsAuthenticated\n"
            "    permission_classes = [IsAuthenticated]\n",
            "not_determined",
        ),
        (
            "    from rest_framework.permissions import *\n"
            "    permission_classes = [IsAuthenticated]\n",
            "not_determined",
        ),
        (
            "    if True:\n"
            "        class IsAuthenticated(AllowAny):\n"
            "            pass\n"
            "    permission_classes = [IsAuthenticated]\n",
            "not_determined",
        ),
        (
            "    if True:\n"
            "        def IsAuthenticated():\n"
            "            pass\n"
            "    permission_classes = [IsAuthenticated]\n",
            "not_determined",
        ),
    ],
    ids=[
        "aliased_import_shadows_module",
        "wildcard_import_in_class",
        "nested_class_shadows_module",
        "nested_func_shadows_module",
    ],
)
def test_class_body_import_shadowing(tmp_path: Path, body: str, expected: str) -> None:
    files = dict(FILES)
    files["shop/views.py"] += f"\nclass ShadowedImportView(Base):\n{body}"
    files["shop/urls.py"] += (
        "\nurlpatterns.append(path('ShadowedImport/', views.ShadowedImportView.as_view()))\n"
    )
    _write(tmp_path / "repo", files)
    assert _index(tmp_path / "repo", tmp_path / "cache")["/ShadowedImport/", "GET"][0] == expected


@pytest.mark.parametrize(
    ("extra_files", "url_line"),
    [
        (
            {},
            "from shop.views import Closed, Open\n"
            "Closed = Open\n"
            "urlpatterns.append(path('ReplacedClosed/', Closed.as_view()))\n",
        ),
        (
            {
                "shop/reexport.py": (
                    "from shop.views import Closed\n"
                    "from shop.opened_views import *\n"
                ),
                "shop/opened_views.py": (
                    "from rest_framework.permissions import AllowAny\n"
                    "from rest_framework.views import APIView\n"
                    "class Closed(APIView):\n"
                    "    permission_classes = [AllowAny]\n"
                ),
            },
            "from shop.reexport import Closed as ReexportedClosed\n"
            "urlpatterns.append(path('ReplacedClosed/', ReexportedClosed.as_view()))\n",
        ),
    ],
    ids=["rebound_in_urls", "star_import_shadowed_in_reexport"],
)
def test_urlconf_replaced_view_not_protected(
    tmp_path: Path, extra_files: dict[str, str], url_line: str
) -> None:
    files = {**FILES, **extra_files}
    files["shop/urls.py"] += f"\n{url_line}"
    _write(tmp_path / "repo", files)
    assert (
        _index(tmp_path / "repo", tmp_path / "cache")["/ReplacedClosed/", "GET"][0] != "protected"
    )


@pytest.mark.parametrize(
    "settings_py",
    [
        "from shop.drf_conf import DRF_CONF\nREST_FRAMEWORK = DRF_CONF\n",
        "from shop.drf_conf import DRF_CONF\nREST_FRAMEWORK = {**DRF_CONF}\n",
        f"{SETTINGS}\nfrom shop.drf_conf import DRF_CONF\nREST_FRAMEWORK.update(DRF_CONF)\n",
        f"{SETTINGS}\nfrom shop.drf_conf import DRF_CONF\nREST_FRAMEWORK |= DRF_CONF\n",
    ],
    ids=["assign_var", "dict_splat", "dict_update", "dict_ior"],
)
def test_safe_settings_unreadable_rest_framework(tmp_path: Path, settings_py: str) -> None:
    files = {
        **FILES,
        "shop/drf_conf.py": 'DRF_CONF = {"UNAUTHENTICATED_USER": "shop.perms.Guest"}\n',
        "shop/settings.py": settings_py,
        "shop/views.py": (
            "from rest_framework.authentication import BasicAuthentication\n"
            "from rest_framework.permissions import IsAuthenticated\n"
            "from rest_framework.response import Response\n"
            "from rest_framework.views import APIView\n"
            "class ExplicitClosed(APIView):\n"
            "    authentication_classes = [BasicAuthentication]\n"
            "    permission_classes = [IsAuthenticated]\n"
            "    def get(self, request):\n"
            "        return Response({})\n"
        ),
        "shop/urls.py": (
            "from django.urls import path\n"
            "from shop import views\n"
            "urlpatterns = [path('ExplicitClosed/', views.ExplicitClosed.as_view())]\n"
        ),
    }
    _write(tmp_path / "repo", files)
    assert (
        _index(tmp_path / "repo", tmp_path / "cache")["/ExplicitClosed/", "GET"][0]
        == "not_determined"
    )


@pytest.mark.parametrize(
    "method_body",
    [
        "        self.__class__.permission_classes = [AllowAny]\n",
        "        self.view.permission_classes = [AllowAny]\n",
        "    @classmethod\n    def reset(cls):\n        cls.permission_classes = [AllowAny]\n",
    ],
    ids=["self_dunder_class", "self_view_attr", "classmethod_cls"],
)
def test_writes_non_direct_self_mutation(tmp_path: Path, method_body: str) -> None:
    files = dict(FILES)
    files["shop/views.py"] += (
        "\nclass MutatedInMethod(Base):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request):\n"
        "        return Response({})\n"
        f"{method_body}"
    )
    files["shop/urls.py"] += (
        "\nurlpatterns.append(path('MutatedInMethod/', views.MutatedInMethod.as_view()))\n"
    )
    _write(tmp_path / "repo", files)
    assert (
        _index(tmp_path / "repo", tmp_path / "cache")["/MutatedInMethod/", "GET"][0]
        == "not_determined"
    )


@pytest.mark.parametrize(
    "patch_line",
    [
        "del views.Closed.permission_classes\n",
        "views.Closed.permission_classes *= 0\n",
    ],
    ids=["cross_module_del", "cross_module_imul"],
)
def test_cross_module_del_and_imul_patches(tmp_path: Path, patch_line: str) -> None:
    files = dict(FILES)
    files["shop/urls.py"] += f"\n{patch_line}"
    _write(tmp_path / "repo", files)
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Closed/", "GET"][0] == "not_determined"


def test_writes_hook_mutation_in_method(tmp_path: Path) -> None:
    files = dict(FILES)
    files["shop/views.py"] += (
        "\nclass HookMutatedInMethod(Base):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request):\n"
        "        return Response({})\n"
        "    @classmethod\n"
        "    def weaken(cls):\n"
        "        cls.check_permissions = lambda self, r: None\n"
    )
    files["shop/urls.py"] += (
        "\nurlpatterns.append(path('HookMutated/', views.HookMutatedInMethod.as_view()))\n"
    )
    _write(tmp_path / "repo", files)
    assert (
        _index(tmp_path / "repo", tmp_path / "cache")["/HookMutated/", "GET"][0] == "not_determined"
    )


def test_safe_settings_explicit_unauthenticated_token_none(tmp_path: Path) -> None:
    files = dict(FILES)
    files["shop/settings.py"] = (
        'REST_FRAMEWORK = {\n'
        '    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],\n'
        '    "UNAUTHENTICATED_TOKEN": None,\n'
        "}\n"
    )
    _write(tmp_path / "repo", files)
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Default/", "GET"][0] == "protected"
