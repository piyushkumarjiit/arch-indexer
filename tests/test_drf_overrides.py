"""Django REST views with their own ``dispatch()``, ``handle_exception()`` and the like."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_drf_login import (
    FILES,
    OPEN,
    PROTECTED,
    PROTECTED_OVERRIDES,
    SETTINGS,
    _index,
    _write,
)


@pytest.fixture(scope="module")
def shop(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("drf")
    _write(root / "repo", FILES)
    return _index(root / "repo", root / "cache")


# Refused in fact, but by a view with an override, and no override is read.
NOT_PROVEN = {
    ("/CachedDispatch/", "POST"),
    ("/Careful/", "GET"),
    ("/HeaderFirst/", "GET"),
    ("/OldSuper/", "GET"),
    ("/SafeInitial/", "GET"),
}


def test_overrides_that_keep_the_refusal_are_not_proven(shop: dict) -> None:
    assert sorted(k for k in NOT_PROVEN if shop[k][0] != "not_determined") == []


def test_functions_and_combined_permissions_protect(shop: dict) -> None:
    wanted = (PROTECTED | PROTECTED_OVERRIDES) - NOT_PROVEN
    assert sorted(k for k in wanted if shop[k][0] != "protected") == []


def test_no_open_route_is_protected_when_overrides_are_read(shop: dict) -> None:
    assert sorted(k for k in OPEN if shop[k][0] != "not_determined") == []


def test_a_cached_answer_is_not_a_refusal(shop: dict) -> None:
    assert shop["/Cached/", "GET"][0] == "not_determined"
    assert shop["/CachedDispatch/", "GET"][0] == "not_determined"
    assert shop["/CachedDispatch/", "POST"][0] == "not_determined"  # an override is not read


def test_an_exception_handler_with_another_answer_is_not_proven(tmp_path: Path) -> None:
    more = 'REST_FRAMEWORK["EXCEPTION_HANDLER"] = "shop.answers.passes_on"\n'
    _write(tmp_path / "repo", {**FILES, "shop/settings.py": SETTINGS + more})
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Closed/", "GET"][0] == "not_determined"


def test_an_added_library_authenticator_keeps_the_label(tmp_path: Path) -> None:
    token = "rest_framework.authentication.TokenAuthentication"
    more = f'\nREST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"] += ("{token}",)\n'
    _write(tmp_path / "repo", {**FILES, "shop/settings.py": SETTINGS + more})
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Default/", "GET"][0] == "protected"
