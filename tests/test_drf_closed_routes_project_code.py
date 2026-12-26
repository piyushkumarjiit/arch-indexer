"""The routes of ``test_drf_closed_routes`` again, now that code written in the project is read."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_drf_closed_routes import (
    _HANDLER,
    FILES,
    OPEN_ROUTES,
    REFUSED_HANDLERS_LATER,
    REFUSED_LATER_ROUTES,
    SETTINGS,
)
from tests.test_drf_login import _index, _write

# Refused in fact, but by an authenticator of the project, or by code that is not on the list.
NOT_READ = {"/NamedCookieAuthView/", "/KeepsNameView/"}


@pytest.fixture(scope="module")
def routes(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("atk")
    _write(root / "repo", FILES)
    return _index(root / "repo", root / "cache")


def test_reading_project_code_opens_no_hole(routes: dict) -> None:
    assert sorted(r for r in OPEN_ROUTES if routes[r, "GET"][0] != "not_determined") == []


@pytest.mark.parametrize("route", sorted(REFUSED_LATER_ROUTES))
def test_project_code_that_refuses_keeps_its_label(routes: dict, route: str) -> None:
    assert routes[route, "GET"][0] == ("not_determined" if route in NOT_READ else "protected")


@pytest.mark.parametrize("name", REFUSED_HANDLERS_LATER)
def test_a_handler_that_uses_project_code_is_not_proven(tmp_path: Path, name: str) -> None:
    files = {**FILES, "atk/settings.py": SETTINGS + _HANDLER.format(name)}
    _write(tmp_path / "repo", files)
    assert _index(tmp_path / "repo", tmp_path / "cache")["/Base/", "GET"][0] == "not_determined"


# Real DRF 3.18.3 answers ``GET`` with 200 and ``POST`` with 401.
_BY_ACTION = {
    "atk/sets.py": """
from rest_framework import viewsets
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
class Notes(viewsets.ViewSet):
    def get_permissions(self):
        if self.action == "list":
            return [AllowAny()]
        return [IsAuthenticated()]
    def list(self, request): return Response("in")
    def create(self, request): return Response("in")
""",
    "atk/urls.py": """
from django.urls import path
from atk.sets import Notes
MORE = {"post": "list"}
urlpatterns = [
    path("notes/", Notes.as_view({"get": "list", "post": "create"})),
    path("splat/", Notes.as_view({"post": "create", **MORE})),  # lets everybody post
]
""",
}


def test_as_view_tells_get_permissions_the_action(tmp_path: Path) -> None:
    _write(tmp_path / "repo", {**FILES, **_BY_ACTION})
    got = _index(tmp_path / "repo", tmp_path / "cache")
    assert got["/notes/", "GET"][0] == "not_determined"
    assert got["/notes/", "POST"][0] == "protected"
    assert {v[0] for k, v in got.items() if k[0] == "/splat/"} == {"not_determined"}
