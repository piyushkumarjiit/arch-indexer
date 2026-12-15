"""Two-direction Go partial Tier-2 edit-equivalence tests (PR-W2-1a)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from arch_indexer.bench.run import _apply_return_type_edit
from arch_indexer.indexer import run_index


def _index_and_read_graph(repo: Path, cache: Path, docs: Path, *, force_full: bool) -> dict:
    run_index(
        repo,
        cache_dir=str(cache),
        docs_dir=str(docs),
        offline=True,
        force_full=force_full,
    )
    return json.loads((docs / "graph.json").read_text(encoding="utf-8"))


def test_go_partial_tier2_forward_context_edit_equiv(tmp_path: Path) -> None:
    """Editing a Go file preserves imported and same-package context on partial_tier2."""
    repo = tmp_path / "inc" / "app"
    (repo / "model").mkdir(parents=True)
    (repo / "auth").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (repo / "model" / "store.go").write_text(
        """package model

import "database/sql"

const ApiPrefix = "/api"

type Store struct {
\tDB *sql.DB
}

func NewStore() *Store {
\treturn &Store{}
}
""",
        encoding="utf-8",
    )
    (repo / "auth" / "consts.go").write_text(
        """package auth

const VersionPrefix = "/v1"
""",
        encoding="utf-8",
    )
    auth_file = repo / "auth" / "auth.go"
    auth_file.write_text(
        """package auth

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
\t"example.com/app/model"
)

func Routes(r chi.Router, s *model.Store) {
\tr.Get(model.ApiPrefix+VersionPrefix+"/login", func(w http.ResponseWriter, req *http.Request) {
\t\t_, _ = s.DB.Query("SELECT 1")
\t})
}
""",
        encoding="utf-8",
    )

    inc_cache = tmp_path / "inc_cache"
    inc_docs = tmp_path / "inc_docs"
    _index_and_read_graph(repo, inc_cache, inc_docs, force_full=True)

    # Edit auth/auth.go (forward context from model/store.go and auth/consts.go must survive)
    auth_file.write_text(
        auth_file.read_text(encoding="utf-8") + "\nfunc _noopHelper() int {\n\treturn 0\n}\n",
        encoding="utf-8",
    )
    inc_graph = _index_and_read_graph(repo, inc_cache, inc_docs, force_full=False)

    full_repo = tmp_path / "full" / "app"
    full_repo.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(repo, full_repo)
    full_graph = _index_and_read_graph(
        full_repo, tmp_path / "full_cache", tmp_path / "full_docs", force_full=True
    )

    assert inc_graph == full_graph


def test_go_partial_tier2_reverse_import_widening_edit_equiv(tmp_path: Path) -> None:
    """Changing an exported Go const/return type widens partial_tier2 to reverse importers."""
    repo = tmp_path / "inc" / "app"
    (repo / "model").mkdir(parents=True)
    (repo / "service").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    model_file = repo / "model" / "repo.go"
    model_file.write_text(
        """package model

const BaseRoute = "/v1"

type RepoA struct{}

func (r *RepoA) Save() {}

type RepoB struct{}

func (r *RepoB) Save() {}

func GetRepo() *RepoA {
\treturn &RepoA{}
}
""",
        encoding="utf-8",
    )
    (repo / "service" / "handler.go").write_text(
        """package service

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
\t"example.com/app/model"
)

func Routes(r chi.Router) {
\tr.Get(model.BaseRoute+"/items", func(w http.ResponseWriter, req *http.Request) {
\t\tmodel.GetRepo().Save()
\t})
}
""",
        encoding="utf-8",
    )

    inc_cache = tmp_path / "inc_cache"
    inc_docs = tmp_path / "inc_docs"
    _index_and_read_graph(repo, inc_cache, inc_docs, force_full=True)

    # Mutate exported const and return type in model/repo.go
    model_file.write_text(
        model_file.read_text(encoding="utf-8")
        .replace('const BaseRoute = "/v1"', 'const BaseRoute = "/v2"')
        .replace(
            "func GetRepo() *RepoA {\n\treturn &RepoA{}\n}",
            "func GetRepo() *RepoB {\n\treturn &RepoB{}\n}",
        ),
        encoding="utf-8",
    )
    inc_graph = _index_and_read_graph(repo, inc_cache, inc_docs, force_full=False)

    full_repo = tmp_path / "full" / "app"
    full_repo.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(repo, full_repo)
    full_graph = _index_and_read_graph(
        full_repo, tmp_path / "full_cache", tmp_path / "full_docs", force_full=True
    )

    assert inc_graph == full_graph


def test_go_partial_tier2_reverse_import_widening_nested_go_mod_edit_equiv(
    tmp_path: Path,
) -> None:
    """Reverse-import widening works when go.mod lives below the repo root."""
    repo = tmp_path / "inc" / "app"
    mod = repo / "backend"
    (mod / "model").mkdir(parents=True)
    (mod / "service").mkdir(parents=True)
    (mod / "go.mod").write_text("module example.com/svc\n\ngo 1.22\n", encoding="utf-8")
    model_file = mod / "model" / "routes.go"
    model_file.write_text(
        """package model

const BaseRoute = "/v1"
""",
        encoding="utf-8",
    )
    (mod / "service" / "handler.go").write_text(
        """package service

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
\t"example.com/svc/model"
)

func Routes(r chi.Router) {
\tr.Get(model.BaseRoute+"/items", func(w http.ResponseWriter, req *http.Request) {})
}
""",
        encoding="utf-8",
    )

    inc_cache = tmp_path / "inc_cache"
    inc_docs = tmp_path / "inc_docs"
    _index_and_read_graph(repo, inc_cache, inc_docs, force_full=True)

    model_file.write_text(
        model_file.read_text(encoding="utf-8").replace('"/v1"', '"/v2"'), encoding="utf-8"
    )
    inc_graph = _index_and_read_graph(repo, inc_cache, inc_docs, force_full=False)

    full_repo = tmp_path / "full" / "app"
    full_repo.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(repo, full_repo)
    full_graph = _index_and_read_graph(
        full_repo, tmp_path / "full_cache", tmp_path / "full_docs", force_full=True
    )

    assert "/v2/items" in json.dumps(full_graph)
    assert inc_graph == full_graph


def test_apply_return_type_edit_go_and_python(tmp_path: Path) -> None:
    """_apply_return_type_edit mutates scalar return types for reverse-widening sweeps."""
    go_file = tmp_path / "svc.go"
    go_file.write_text('package svc\n\nfunc Name() string {\n\treturn "ok"\n}\n', encoding="utf-8")
    assert _apply_return_type_edit(go_file) is True
    assert "func Name() int {" in go_file.read_text(encoding="utf-8")

    py_file = tmp_path / "svc.py"
    py_file.write_text("def count() -> int:\n    return 1\n", encoding="utf-8")
    assert _apply_return_type_edit(py_file) is True
    assert "def count() -> str:" in py_file.read_text(encoding="utf-8")

    txt_file = tmp_path / "notes.txt"
    txt_file.write_text("hello\n", encoding="utf-8")
    assert _apply_return_type_edit(txt_file) is False
