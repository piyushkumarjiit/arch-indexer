"""Login rules that a Django REST project writes itself: permissions, routers, authenticators."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_drf_login import (
    FILES,
    OPEN,
    PROTECTED,
    PROTECTED_LATER,
    PROTECTED_OVERRIDES,
    _index,
    _write,
)
from tests.test_drf_overrides import NOT_PROVEN

# Refused in fact, but their module also passes ``setattr`` on, so no builtin there is certain.
UNCERTAIN = {("/LoggingAuthView/", "GET"), ("/OldSuperGet/", "GET")}
# Refused in fact, but by an authenticator of the project.
UNCERTAIN |= {("/LibraryAuth/", "GET"), ("/TokenAuth/", "GET"), ("/TokenAuth/", "POST")}
# Refused in fact, but with code that is not on the closed list: ``bool()``, ``getattr()``, ``try``,
# ``__init__()``, ``request.auth``, or a method that the permission calls on itself.
UNCERTAIN |= {
    (f"/{name}/", method)
    for name in ("Member", "MemberChild", "OrClosed", "RoleNone", "TokenOnly", "ViaHelper")
    for method in ("GET", "POST")
}
UNCERTAIN |= {("/ViewFlagClosed/", "GET"), ("/api/bymap/", "POST")}


@pytest.fixture(scope="module")
def shop(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("drf")
    _write(root / "repo", FILES)
    return _index(root / "repo", root / "cache")


def test_project_code_that_refuses_a_stranger_protects(shop: dict) -> None:
    wanted = (PROTECTED | PROTECTED_OVERRIDES | PROTECTED_LATER) - NOT_PROVEN - UNCERTAIN
    assert {shop[k][0] for k in UNCERTAIN} == {"not_determined"}
    assert sorted(k for k in wanted if shop[k][0] != "protected") == []


def test_no_open_route_is_protected_when_project_code_is_read(shop: dict) -> None:
    assert sorted(k for k in OPEN if shop[k][0] != "not_determined") == []


def test_the_refusing_permission_is_named(shop: dict) -> None:
    assert shop["/SuperMember/", "GET"][1] == ["SuperMember"]
    assert shop["/api/shut/", "GET"][1] == ["IsAuthenticated"]


def test_opening_a_project_permission_equals_a_full_index(tmp_path: Path) -> None:
    files = dict(FILES)
    files["config/settings.py"] = files.pop("shop/settings.py")
    files["config/urls.py"] = files.pop("shop/urls.py")  # another unit than the permission
    repo = tmp_path / "repo"
    _write(repo, files)
    assert _index(repo, tmp_path / "cache")["/SuperMember/", "GET"][0] == "protected"
    checks = "return super().has_permission(request, view) and request.user.is_staff"
    opened = files["shop/perms.py"].replace(checks, "return True")
    assert opened != files["shop/perms.py"]
    _write(repo, {"shop/perms.py": opened})
    edited = _index(repo, tmp_path / "cache")
    assert edited["/SuperMember/", "GET"][0] == "not_determined"
    assert edited == _index(repo, tmp_path / "full", force_full=True)


def test_a_rule_that_hangs_on_a_setting_is_not_proven(shop: dict) -> None:
    assert shop["/SettingFlag/", "GET"][0] == "not_determined"


def test_a_library_authenticator_with_a_changed_header_is_not_trusted(shop: dict) -> None:
    assert shop["/HeaderNameView/", "GET"][0] == "not_determined"
