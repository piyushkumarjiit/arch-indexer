from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.python_plugin import PythonPlugin


def _index_repo(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    for rel, content in files.items():
        full = tmp_path / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content, encoding="utf-8")

    plugin = PythonPlugin()
    file_paths = [tmp_path / rel for rel in sorted(files)]
    unit = IndexUnit(
        unit_id="test", name="test", root_dir=tmp_path, files=file_paths, language="python"
    )
    result = plugin.index_unit_tier2(unit)
    return [ep for ep in result.entrypoints if ep["kind"] == "http"]


def _route_tuples(eps: list[dict]) -> set[tuple[str, str]]:
    return {(ep["method"], ep["route_or_trigger"]) for ep in eps}


def test_blueprint_api_add_namespace_resource_methods(tmp_path: Path) -> None:
    """Blueprint(url_prefix="/api/v1") + Api(bp) + add_namespace(ns, "/teams") + Resource."""
    eps = _index_repo(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/api/__init__.py": (
                "from flask import Blueprint\n"
                "from flask_restx import Api\n"
                "from app.api.v1.teams import teams_namespace\n"
                "\n"
                'api = Blueprint("api", __name__, url_prefix="/api/v1")\n'
                "api_v1 = Api(api)\n"
                'api_v1.add_namespace(teams_namespace, "/teams")\n'
            ),
            "app/api/v1/__init__.py": "",
            "app/api/v1/teams.py": (
                "from flask_restx import Namespace, Resource\n"
                "\n"
                'teams_namespace = Namespace("teams", description="Teams")\n'
                "\n"
                '@teams_namespace.route("/<int:team_id>")\n'
                "class Team(Resource):\n"
                "    def get(self, team_id):\n"
                "        return {}\n"
                "\n"
                "    def patch(self, team_id):\n"
                "        return {}\n"
                "\n"
                "    def delete(self, team_id):\n"
                "        return {}\n"
                "\n"
                "    def _helper(self):\n"
                "        return None\n"
            ),
        },
    )
    assert _route_tuples(eps) == {
        ("GET", "/api/v1/teams/<int:team_id>"),
        ("PATCH", "/api/v1/teams/<int:team_id>"),
        ("DELETE", "/api/v1/teams/<int:team_id>"),
    }
    by_method = {ep["method"]: ep for ep in eps}
    assert by_method["GET"]["symbol_fqname"] == "app.api.v1.teams.Team.get"
    assert by_method["PATCH"]["symbol_fqname"] == "app.api.v1.teams.Team.patch"
    assert by_method["DELETE"]["symbol_fqname"] == "app.api.v1.teams.Team.delete"


def test_namespace_default_path_and_override(tmp_path: Path) -> None:
    """Namespace uses explicit path= or /{name}; add_namespace(path=...) overrides it."""
    eps = _index_repo(
        tmp_path,
        {
            "app.py": (
                "from flask import Flask\n"
                "from flask_restx import Api, Namespace, Resource\n"
                "\n"
                "app = Flask(__name__)\n"
                'api = Api(app, prefix="/api")\n'
                "\n"
                'ns_default = Namespace("items")\n'
                'ns_custom = Namespace("users", path="/custom-users")\n'
                'ns_override = Namespace("old", path="/old-path")\n'
                "\n"
                "api.add_namespace(ns_default)\n"
                "api.add_namespace(ns_custom)\n"
                'api.add_namespace(ns_override, path="/new-path")\n'
                "\n"
                '@ns_default.route("")\n'
                "class ItemList(Resource):\n"
                "    def get(self):\n"
                "        return []\n"
                "\n"
                '@ns_custom.route("/me")\n'
                "class UserMe(Resource):\n"
                "    def get(self):\n"
                "        return {}\n"
                "\n"
                '@ns_override.route("/<int:item_id>")\n'
                "class OverrideItem(Resource):\n"
                "    def put(self, item_id):\n"
                "        return {}\n"
            ),
        },
    )
    assert _route_tuples(eps) == {
        ("GET", "/api/items"),
        ("GET", "/api/custom-users/me"),
        ("PUT", "/api/new-path/<int:item_id>"),
    }


def test_flask_restplus_and_multiple_routes(tmp_path: Path) -> None:
    """flask_restplus imports, stacked @ns.route decorators, and multi-url @ns.route."""
    eps = _index_repo(
        tmp_path,
        {
            "api.py": (
                "from flask import Flask\n"
                "from flask_restplus import Api, Namespace, Resource\n"
                "\n"
                "app = Flask(__name__)\n"
                "api = Api(app)\n"
                'ns = Namespace("widgets")\n'
                'api.add_namespace(ns, "/widgets")\n'
                "\n"
                '@ns.route("")\n'
                '@ns.route("/all", "/list")\n'
                "class Widgets(Resource):\n"
                "    def get(self):\n"
                "        return []\n"
                "\n"
                "    def post(self):\n"
                "        return {}\n"
            ),
        },
    )
    assert _route_tuples(eps) == {
        ("GET", "/widgets"),
        ("POST", "/widgets"),
        ("GET", "/widgets/all"),
        ("POST", "/widgets/all"),
        ("GET", "/widgets/list"),
        ("POST", "/widgets/list"),
    }


def test_api_direct_route_and_init_app(tmp_path: Path) -> None:
    """Api().init_app(bp) and @api.route(...) compose with Blueprint url_prefix."""
    eps = _index_repo(
        tmp_path,
        {
            "ext.py": (
                "from flask_restx import Api, Resource\n"
                "\n"
                "api = Api()\n"
                "\n"
                '@api.route("/health")\n'
                "class Health(Resource):\n"
                "    def head(self):\n"
                "        return ''\n"
                "\n"
                "    def options(self):\n"
                "        return ''\n"
            ),
            "app.py": (
                "from flask import Blueprint\n"
                "from ext import api\n"
                "\n"
                'bp = Blueprint("api", __name__, url_prefix="/v2")\n'
                "api.init_app(bp)\n"
            ),
        },
    )
    assert _route_tuples(eps) == {
        ("HEAD", "/v2/health"),
        ("OPTIONS", "/v2/health"),
    }


def test_indirect_resource_subclass_and_login_required(tmp_path: Path) -> None:
    """Indirect Resource subclass emits routes; @login_required sets auth_symbols."""
    eps = _index_repo(
        tmp_path,
        {
            "app.py": (
                "from flask import Flask\n"
                "from flask_login import login_required\n"
                "from flask_restx import Api, Namespace, Resource\n"
                "\n"
                "app = Flask(__name__)\n"
                "api = Api(app)\n"
                'ns = Namespace("secret", path="/secret")\n'
                "api.add_namespace(ns)\n"
                "\n"
                "class BaseResource(Resource):\n"
                "    pass\n"
                "\n"
                '@ns.route("/data")\n'
                "class SecretData(BaseResource):\n"
                "    @login_required\n"
                "    def get(self):\n"
                "        return {}\n"
                "\n"
                '@ns.route("/not-a-resource")\n'
                "class PlainClass:\n"
                "    def get(self):\n"
                "        return {}\n"
            ),
        },
    )
    assert _route_tuples(eps) == {("GET", "/secret/data")}
    assert json.loads(eps[0]["auth_symbols_json"]) == ["login_required"]


def test_constant_prefix_and_route_expression(tmp_path: Path) -> None:
    """Constants in url_prefix, add_namespace path, and @ns.route are resolved."""
    eps = _index_repo(
        tmp_path,
        {
            "app.py": (
                "from flask import Blueprint\n"
                "from flask_restx import Api, Namespace, Resource\n"
                "\n"
                'API_PREFIX = "/api/v3"\n'
                'NS_PATH = "/orders"\n'
                'ITEM_ROUTE = "/<int:order_id>"\n'
                "\n"
                'bp = Blueprint("api", __name__, url_prefix=API_PREFIX)\n'
                "api = Api(bp)\n"
                'ns = Namespace("orders")\n'
                "api.add_namespace(ns, NS_PATH)\n"
                "\n"
                "@ns.route(ITEM_ROUTE)\n"
                "class Order(Resource):\n"
                "    def get(self, order_id):\n"
                "        return {}\n"
            ),
        },
    )
    assert _route_tuples(eps) == {("GET", "/api/v3/orders/<int:order_id>")}
