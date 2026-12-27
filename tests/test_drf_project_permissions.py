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
from tests.test_drf_project_shapes import FILES as SHAPES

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
# Refused in fact, but ``shop`` sets ``has_permission`` on a class, and has views with the names of
# its permissions; the others make a list of their own in ``get_permissions()``.
UNCERTAIN |= {
    (f"/{name}/", method) for name in ("SuperMember", "ViaGet") for method in ("GET", "POST")
}
UNCERTAIN |= {
    (f"/{path}/", "POST") for path in ("ByMethod", "WriteLogin", "api/byaction", "api/things")
}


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


def test_the_refusing_permission_is_named(shop: dict, tmp_path: Path) -> None:
    _write(tmp_path / "repo", SHAPES)
    got = _index(tmp_path / "repo", tmp_path / "cache")
    assert got["/member/", "GET"][1] == ["Member"]
    assert got["/notes/", "GET"][1] == ["IsAuthenticated"]
    assert shop["/api/shut/", "GET"][1] == ["IsAuthenticated"]


def test_opening_a_project_permission_equals_a_full_index(tmp_path: Path) -> None:
    files = dict(SHAPES)
    files["config/settings.py"] = files.pop("atk/settings.py").replace("atk.urls", "config.urls")
    files["config/urls.py"] = files.pop("atk/urls.py")  # another unit than the permission
    repo = tmp_path / "repo"
    _write(repo, files)
    assert _index(repo, tmp_path / "cache")["/member/", "GET"][0] == "protected"
    checks = "return request.user and request.user.is_authenticated"
    opened = files["atk/perms.py"].replace(checks, "return True")
    assert opened != files["atk/perms.py"]
    _write(repo, {"atk/perms.py": opened})
    edited = _index(repo, tmp_path / "cache")
    assert edited["/member/", "GET"][0] == "not_determined"
    assert edited == _index(repo, tmp_path / "full", force_full=True)


def test_a_rule_that_hangs_on_a_setting_is_not_proven(shop: dict) -> None:
    assert shop["/SettingFlag/", "GET"][0] == "not_determined"


def test_a_library_authenticator_with_a_changed_header_is_not_trusted(shop: dict) -> None:
    assert shop["/HeaderNameView/", "GET"][0] == "not_determined"
