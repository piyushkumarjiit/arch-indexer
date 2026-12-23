"""Corpus manifest validation and pinned-SHA scratch repository fetcher."""

from __future__ import annotations

import re
import shutil
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

VALID_TRACKS = frozenset(
    {
        "core",
        "rust",
        "csharp",
        "holdout",
        "core_v2",
        "holdout_v2",
        "holdout_csharp",
        "holdout_v3a",
        "holdout_v3a_rust",
        "holdout_v3b",
        "holdout_v3c",
        "holdout_v3_wild",
    }
)
VALID_SIZES = frozenset({"small", "medium", "large"})
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


@dataclass(frozen=True)
class CorpusEntry:
    """Single pinned repository entry from benchmarks/corpus.toml."""

    slug: str
    repo: str
    sha: str
    track: str
    size_class: str
    languages: tuple[str, ...]
    framework_versions: dict[str, str]
    license: str
    key_path: str
    key_sha256: str
    role: str = ""


def _validate_entry(raw: dict[str, Any], idx: int) -> CorpusEntry:
    slug = str(raw.get("slug", "")).strip()
    repo = str(raw.get("repo", "")).strip()
    sha = str(raw.get("sha", "")).strip()
    track = str(raw.get("track", "")).strip()
    size_class = str(raw.get("size_class", "")).strip()
    languages = raw.get("languages")
    fw = raw.get("framework_versions")
    lic = str(raw.get("license", "")).strip()

    if not slug or not repo or not lic:
        raise ValueError(f"corpus entry #{idx}: slug, repo, and license are required")
    if not _SHA_RE.match(sha):
        raise ValueError(f"corpus entry {slug!r}: invalid 40-char hex sha {sha!r}")
    if track not in VALID_TRACKS or size_class not in VALID_SIZES:
        raise ValueError(f"corpus entry {slug!r}: invalid track/size_class")
    if not isinstance(languages, list) or not languages or not isinstance(fw, dict):
        raise ValueError(f"corpus entry {slug!r}: invalid languages or framework_versions")

    return CorpusEntry(
        slug=slug,
        repo=repo,
        sha=sha,
        track=track,
        size_class=size_class,
        languages=tuple(str(lang) for lang in languages),
        framework_versions={str(k): str(v) for k, v in fw.items()},
        license=lic,
        key_path=str(raw.get("key_path", "")).strip(),
        key_sha256=str(raw.get("key_sha256", "")).strip(),
        role=str(raw.get("role", "")).strip(),
    )


def load_corpus(
    path: Path, track: str | None = None, repos: list[str] | None = None
) -> list[CorpusEntry]:
    """Load, validate, and optionally filter entries from corpus.toml."""
    raw_repos = tomllib.loads(path.read_text(encoding="utf-8")).get("repos")
    if not isinstance(raw_repos, list) or not raw_repos:
        raise ValueError(f"{path}: expected non-empty [[repos]] array")

    entries: list[CorpusEntry] = []
    seen: set[str] = set()
    for idx, raw in enumerate(raw_repos):
        entry = _validate_entry(raw, idx)
        if entry.slug in seen:
            raise ValueError(f"duplicate corpus slug {entry.slug!r}")
        seen.add(entry.slug)
        entries.append(entry)

    if track and track != "all":
        if track not in VALID_TRACKS:
            raise ValueError(f"unknown track {track!r}")
        entries = [e for e in entries if e.track == track]
    if repos:
        wanted = set(repos)
        available = {e.slug for e in entries}
        if unknown := wanted - available:
            raise ValueError(f"unknown repo slug(s): {sorted(unknown)}")
        entries = [e for e in entries if e.slug in wanted]
    return entries


def resolve_repo_url(repo: str) -> str:
    """Return a cloneable git URL for a GitHub slug or local/explicit URL."""
    if repo.startswith(("https://", "http://", "file://", "/")):
        return repo
    return f"https://github.com/{repo}.git"


def _run_git(args: list[str]) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout.strip()


def fetch_repo(entry: CorpusEntry, scratch_dir: Path) -> tuple[Path, bool]:
    """Fetch pinned SHA into <scratch_dir>/repos/<slug>; return (path, fetched)."""
    dest = scratch_dir / "repos" / entry.slug
    if dest.exists():
        if (dest / ".git").exists():
            try:
                head = _run_git(["-C", str(dest), "rev-parse", "HEAD"])
                dirty = _run_git(["-C", str(dest), "status", "--porcelain"])
                if head == entry.sha and not dirty:
                    return dest, False
            except subprocess.CalledProcessError:
                pass
        shutil.rmtree(dest)

    dest.parent.mkdir(parents=True, exist_ok=True)
    _run_git(["init", str(dest)])
    _run_git(["-C", str(dest), "remote", "add", "origin", resolve_repo_url(entry.repo)])
    _run_git(["-C", str(dest), "fetch", "--depth", "1", "origin", entry.sha])
    _run_git(["-C", str(dest), "checkout", "--detach", "FETCH_HEAD"])

    if _run_git(["-C", str(dest), "rev-parse", "HEAD"]) != entry.sha:
        raise RuntimeError(f"fetched HEAD != pinned {entry.sha} for {entry.slug}")
    return dest, True
