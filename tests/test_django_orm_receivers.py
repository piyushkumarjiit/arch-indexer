# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Django ORM manager and QuerySet receiver typing."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.config import RepoCachePaths
from arch_indexer.store import IndexStore


def _index_repo(repo: Path, cache: Path, docs: Path) -> RepoCachePaths:
    main(["index", "--offline", str(repo), "--cache-dir", str(cache), "--docs-dir", str(docs)])
    return RepoCachePaths.from_repo(repo, cache_dir_override=cache)


def _call_edges(db_path: Path) -> set[tuple[str, str]]:
    with IndexStore(db_path) as store:
        rows = store.conn.execute(
            "SELECT caller_fqname, callee_fqname FROM call_edges WHERE edge_kind = 'call'"
        ).fetchall()
    return {(r[0], r[1]) for r in rows}


def test_direct_manager_single_object_methods(tmp_path: Path) -> None:
    """Direct Model.objects.{get,first,last,create,earliest,latest} bind receiver to Model."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        """\
from django.db import models


class Check(models.Model):
    def ping(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "views.py").write_text(
        """\
from pkg.models import Check


def via_get() -> None:
    c = Check.objects.get(id=1)
    c.ping()


def via_first() -> None:
    c = Check.objects.first()
    c.ping()


def via_last() -> None:
    c = Check.objects.last()
    c.ping()


def via_create() -> None:
    c = Check.objects.create(name="a")
    c.ping()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.views.via_get", "pkg.models.Check.ping") in edges
    assert ("pkg.views.via_first", "pkg.models.Check.ping") in edges
    assert ("pkg.views.via_last", "pkg.models.Check.ping") in edges
    assert ("pkg.views.via_create", "pkg.models.Check.ping") in edges


def test_parameter_rebind_with_manager_get(tmp_path: Path) -> None:
    """Rebinding a typed optional parameter with Model.objects.get preserves its class."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        """\
from django.db import models


class Check(models.Model):
    def ping(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "views.py").write_text(
        """\
from pkg.models import Check


def ping(code: str, check: Check | None = None) -> None:
    if check is None:
        check = Check.objects.get(code=code)
    check.ping()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.views.ping", "pkg.models.Check.ping") in edges


def test_single_line_chained_queryset(tmp_path: Path) -> None:
    """Chained QuerySet methods ending in .first()/.get() bind receiver to Model."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        """\
from django.db import models


class Check(models.Model):
    def ping(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "views.py").write_text(
        """\
from pkg.models import Check


def chained() -> None:
    c = Check.objects.select_for_update().filter(active=True).first()
    c.ping()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.views.chained", "pkg.models.Check.ping") in edges


def test_multi_statement_queryset_variable_chain(tmp_path: Path) -> None:
    """QuerySet variables track model without pretending to be model instances."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        """\
from django.db import models


class Profile(models.Model):
    def send_report(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "reports.py").write_text(
        """\
from pkg.models import Profile


def handle_one_report() -> None:
    q = Profile.objects.filter(reports="monthly")
    q = q.exclude(disabled=True)
    p = q.first()
    p.send_report()


def wrong_call_on_queryset() -> None:
    q = Profile.objects.filter(reports="monthly")
    q.send_report()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.reports.handle_one_report", "pkg.models.Profile.send_report") in edges
    assert ("pkg.reports.wrong_call_on_queryset", "pkg.models.Profile.send_report") not in edges


def test_get_or_create_and_update_or_create_unpacking_and_subscript(tmp_path: Path) -> None:
    """get_or_create/update_or_create bind first unpacked target or [0] subscript only."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        """\
from django.db import models


class Profile(models.Model):
    def save_x(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "views.py").write_text(
        """\
from pkg.models import Profile


def via_unpack() -> None:
    p, created = Profile.objects.get_or_create(user_id=1)
    p.save_x()


def via_unpack_second() -> None:
    p, created = Profile.objects.get_or_create(user_id=1)
    created.save_x()


def via_subscript() -> None:
    p2 = Profile.objects.update_or_create(user_id=1)[0]
    p2.save_x()


def via_plain_tuple() -> None:
    t = Profile.objects.get_or_create(user_id=1)
    t.save_x()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.views.via_unpack", "pkg.models.Profile.save_x") in edges
    assert ("pkg.views.via_subscript", "pkg.models.Profile.save_x") in edges
    assert ("pkg.views.via_unpack_second", "pkg.models.Profile.save_x") not in edges
    assert ("pkg.views.via_plain_tuple", "pkg.models.Profile.save_x") not in edges


def test_for_loop_over_queryset(tmp_path: Path) -> None:
    """Iterating over a QuerySet expression or variable binds loop variable to Model."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        """\
from django.db import models


class Check(models.Model):
    def ping(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "jobs.py").write_text(
        """\
from pkg.models import Check


def direct_loop() -> None:
    for c in Check.objects.filter(active=True):
        c.ping()


def var_loop() -> None:
    q = Check.objects.all()
    for c in q:
        c.ping()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.jobs.direct_loop", "pkg.models.Check.ping") in edges
    assert ("pkg.jobs.var_loop", "pkg.models.Check.ping") in edges


def test_custom_manager_method_with_return_annotation(tmp_path: Path) -> None:
    """Custom manager methods returning Model or QuerySet[Model] bind receivers properly."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        """\
from django.db import models
from django.db.models import QuerySet


class ProfileManager(models.Manager):
    def for_user(self, user) -> "Profile":
        return self.get(user=user)

    def active(self) -> QuerySet["Profile"]:
        return self.filter(active=True)


class Profile(models.Model):
    objects = ProfileManager()

    def send(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "views.py").write_text(
        """\
from pkg.models import Profile


def login(user) -> None:
    p = Profile.objects.for_user(user)
    p.send()


def active_first() -> None:
    q = Profile.objects.active()
    p = q.first()
    p.send()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.views.login", "pkg.models.Profile.send") in edges
    assert ("pkg.views.active_first", "pkg.models.Profile.send") in edges


def test_abstract_base_model_inheritance(tmp_path: Path) -> None:
    """Models inheriting indirectly from django.db.models.Model are detected."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        """\
from django.db import models


class Base(models.Model):
    class Meta:
        abstract = True


class Child(Base):
    def run(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "views.py").write_text(
        """\
from pkg.models import Child


def execute() -> None:
    x = Child.objects.get(pk=1)
    x.run()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.views.execute", "pkg.models.Child.run") in edges


def test_get_object_or_404_shortcut(tmp_path: Path) -> None:
    """django.shortcuts.get_object_or_404 binds receiver for Model and QuerySet args."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        """\
from django.db import models


class Check(models.Model):
    def ping(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "views.py").write_text(
        """\
from django.shortcuts import get_object_or_404
from pkg.models import Check


def from_model() -> None:
    c = get_object_or_404(Check, code=1)
    c.ping()


def from_queryset() -> None:
    c = get_object_or_404(Check.objects.select_related("project"), code=1)
    c.ping()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.views.from_model", "pkg.models.Check.ping") in edges
    assert ("pkg.views.from_queryset", "pkg.models.Check.ping") in edges


def test_negative_control_non_django_class_with_objects(tmp_path: Path) -> None:
    """Plain Python classes with .objects must not receive Django ORM bindings."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "plain.py").write_text(
        """\
class Plain:
    objects = None

    def ping(self) -> None:
        pass


def call_plain() -> None:
    x = Plain.objects.get(id=1)
    x.ping()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.plain.call_plain", "pkg.plain.Plain.ping") not in edges


def test_negative_control_variable_reassignment_clears_binding(tmp_path: Path) -> None:
    """Reassigning an ORM-bound variable to an unknown expression clears the binding."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        """\
from django.db import models


class Check(models.Model):
    def ping(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "views.py").write_text(
        """\
from pkg.models import Check


def unknown_fn():
    return None


def reassigned() -> None:
    c = Check.objects.get(id=1)
    c = unknown_fn()
    c.ping()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.views.reassigned", "pkg.models.Check.ping") not in edges


def test_negative_control_non_manager_class_attribute_on_model(tmp_path: Path) -> None:
    """Only manager-typed class attributes on a Django model yield ORM bindings."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        """\
from django.db import models


class LocalSettings:
    def get(self, key):
        return key

    def filter(self, key):
        return [key]


class PublishedManager(models.Manager):
    pass


class Book(models.Model):
    cfg = LocalSettings()
    published = PublishedManager()

    def ping(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "views.py").write_text(
        """\
from pkg.models import Book


def from_settings() -> None:
    v = Book.cfg.get("k")
    v.ping()


def loop_settings() -> None:
    for v in Book.cfg.filter("k"):
        v.ping()


def from_manager() -> None:
    b = Book.published.get(id=1)
    b.ping()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.views.from_settings", "pkg.models.Book.ping") not in edges
    assert ("pkg.views.loop_settings", "pkg.models.Book.ping") not in edges
    assert ("pkg.views.from_manager", "pkg.models.Book.ping") in edges


def test_from_queryset_manager_on_objects_resolves_custom_method(tmp_path: Path) -> None:
    """A ``Manager.from_queryset(...)`` manager on ``objects`` keeps custom-method typing."""
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        """\
from django.db import models


class BookQuerySet(models.QuerySet):
    pass


class BookManager(models.Manager.from_queryset(BookQuerySet)):
    def recent(self) -> "Book":
        return self.first()


class Book(models.Model):
    objects = BookManager()

    def ping(self) -> None:
        pass
""",
        encoding="utf-8",
    )
    (repo / "pkg" / "views.py").write_text(
        """\
from pkg.models import Book


def from_custom() -> None:
    b = Book.objects.recent()
    b.ping()
""",
        encoding="utf-8",
    )
    paths = _index_repo(repo, tmp_path / "cache", tmp_path / "docs")
    edges = _call_edges(paths.index_db)
    assert ("pkg.views.from_custom", "pkg.models.Book.ping") in edges
