"""Deterministic fresh-project draw script for unseen benchmark evaluation."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import tomllib
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

EXCLUDED_NAME_KEYWORDS = (
    "template",
    "boilerplate",
    "starter",
    "example",
    "tutorial",
    "demo",
)
_KEYWORD_RE = re.compile(
    r"(?:^|[^a-z0-9])(" + "|".join(EXCLUDED_NAME_KEYWORDS) + r")s?(?:[^a-z0-9]|$)",
    re.IGNORECASE,
)

ECOSYSTEM_LANGUAGES: dict[str, str] = {
    "go": "Go",
    "npm": "TypeScript",
    "ts": "TypeScript",
    "typescript": "TypeScript",
    "js": "JavaScript",
    "javascript": "JavaScript",
    "python": "Python",
    "pypi": "Python",
    "java": "Java",
    "maven": "Java",
    "csharp": "C#",
    "nuget": "C#",
    "rust": "Rust",
    "cargo": "Rust",
}

FetcherFn = Callable[[str], Any]


def load_exclusions(
    corpus_path: Path,
    exclude_file: Path | None = None,
) -> frozenset[str]:
    """Load excluded owner/name slugs from corpus.toml and an optional exclude file."""
    if not corpus_path.exists():
        raise FileNotFoundError(f"Corpus file not found: {corpus_path}")
    excluded: set[str] = set()
    raw = tomllib.loads(corpus_path.read_text(encoding="utf-8"))
    for entry in raw.get("repos") or ():
        if isinstance(entry, Mapping):
            repo = str(entry.get("repo") or "").strip().lower()
            if repo:
                excluded.add(repo)
    if exclude_file is not None:
        if not exclude_file.exists():
            raise FileNotFoundError(f"Exclude file not found: {exclude_file}")
        for line in exclude_file.read_text(encoding="utf-8").splitlines():
            cleaned = line.split("#", 1)[0].strip().lower()
            if cleaned:
                excluded.add(cleaned)
    return frozenset(excluded)


def is_template_or_example(repo: Mapping[str, Any]) -> bool:
    """Return True if repo metadata indicates a template, starter, example, or demo."""
    if repo.get("is_template") or repo.get("archived") or repo.get("fork"):
        return True
    fields = [
        str(repo.get("name") or ""),
        str(repo.get("full_name") or ""),
        str(repo.get("description") or ""),
    ]
    topics = repo.get("topics") or ()
    if isinstance(topics, (list, tuple)):
        fields.extend(str(t) for t in topics)
    return any(_KEYWORD_RE.search(text) for text in fields if text)


def candidate_hash(seed: str, full_name: str) -> str:
    """Compute deterministic sha256 sort key for a candidate repository."""
    return hashlib.sha256(f"{seed}:{full_name}".encode()).hexdigest()


def _gh_api_json(endpoint: str) -> Any:
    """Call `gh api <endpoint>` and parse JSON response."""
    proc = subprocess.run(
        ["gh", "api", endpoint],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def _https_json(endpoint: str) -> Any:
    """Fetch JSON from GitHub REST API over HTTPS."""
    url = f"https://api.github.com/{endpoint.lstrip('/')}"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "arch-indexer-draw-fresh",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def build_search_query(
    *,
    ecosystem: str,
    dependency: str,
    min_stars: int,
    max_stars: int,
    pushed_after: str,
) -> str:
    """Build a GitHub repository search query string."""
    parts = [
        dependency.strip(),
        f"stars:{min_stars}..{max_stars}",
        f"pushed:>={pushed_after}",
        "fork:false",
        "archived:false",
    ]
    lang = ECOSYSTEM_LANGUAGES.get(ecosystem.strip().lower())
    if lang:
        parts.append(f"language:{lang}")
    return " ".join(p for p in parts if p)


def draw_fresh(
    *,
    ecosystem: str,
    dependency: str,
    seed: str,
    min_stars: int = 50,
    max_stars: int = 5000,
    limit: int = 6,
    pushed_after: str | None = None,
    corpus_path: Path = Path("benchmarks/corpus.toml"),
    exclude_file: Path | None = None,
    use_gh: bool = True,
    fetcher: FetcherFn | None = None,
    today: str | None = None,
) -> dict[str, Any]:
    """Search, filter, hash-sort, and pin commits for fresh public repositories."""
    now_date = today or dt.date.today().isoformat()
    if pushed_after is None:
        cutoff = dt.date.fromisoformat(now_date) - dt.timedelta(days=365)
        pushed_after = cutoff.isoformat()

    fetch = fetcher or (_gh_api_json if use_gh else _https_json)
    exclusions = load_exclusions(corpus_path, exclude_file)
    query = build_search_query(
        ecosystem=ecosystem,
        dependency=dependency,
        min_stars=min_stars,
        max_stars=max_stars,
        pushed_after=pushed_after,
    )
    encoded_q = urllib.parse.quote(query, safe="")
    search_payload = fetch(f"search/repositories?q={encoded_q}&sort=stars&order=desc&per_page=100")
    raw_items = search_payload.get("items") or []

    surviving: list[tuple[str, dict[str, Any]]] = []
    for item in raw_items:
        if not isinstance(item, Mapping):
            continue
        full_name = str(item.get("full_name") or "").strip()
        if not full_name or full_name.lower() in exclusions:
            continue
        if is_template_or_example(item):
            continue
        surviving.append((candidate_hash(seed, full_name), dict(item)))

    surviving.sort(key=lambda pair: (pair[0], str(pair[1].get("full_name") or "").lower()))
    selected = surviving[: max(0, limit)]

    candidates: list[dict[str, Any]] = []
    for digest, item in selected:
        full_name = str(item["full_name"])
        branch = str(item.get("default_branch") or "main")
        commit_data = fetch(f"repos/{full_name}/commits/{urllib.parse.quote(branch, safe='')}")
        commit_sha = str(commit_data.get("sha") or "")
        candidates.append(
            {
                "full_name": full_name,
                "commit_sha": commit_sha,
                "default_branch": branch,
                "stars": int(item.get("stargazers_count") or 0),
                "pushed_at": str(item.get("pushed_at") or ""),
                "hash": digest,
            }
        )

    return {
        "date": now_date,
        "seed": seed,
        "ecosystem": ecosystem,
        "dependency": dependency,
        "min_stars": min_stars,
        "max_stars": max_stars,
        "pushed_after": pushed_after,
        "candidates": candidates,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Draw fresh unseen benchmark repositories.")
    parser.add_argument("--ecosystem", required=True, help="Target ecosystem (go, npm, python)")
    parser.add_argument("--dependency", required=True, help="Framework/dependency name to search")
    parser.add_argument("--seed", required=True, help="Published deterministic hash seed")
    parser.add_argument("--min-stars", type=int, default=50)
    parser.add_argument("--max-stars", type=int, default=5000)
    parser.add_argument("--limit", type=int, default=6)
    parser.add_argument("--pushed-after", default=None, help="ISO date YYYY-MM-DD")
    parser.add_argument("--corpus", type=Path, default=Path("benchmarks/corpus.toml"))
    parser.add_argument(
        "--exclude-file",
        type=Path,
        default=None,
        help="Optional newline-delimited owner/name exclusion file",
    )
    parser.add_argument("--snapshot", type=Path, default=None, help="Write dated JSON snapshot")
    parser.add_argument("--https", action="store_true", help="Use plain HTTPS instead of gh api")
    args = parser.parse_args(argv)

    result = draw_fresh(
        ecosystem=args.ecosystem,
        dependency=args.dependency,
        seed=args.seed,
        min_stars=args.min_stars,
        max_stars=args.max_stars,
        limit=args.limit,
        pushed_after=args.pushed_after,
        corpus_path=args.corpus,
        exclude_file=args.exclude_file,
        use_gh=not args.https,
    )
    if args.snapshot is not None:
        args.snapshot.parent.mkdir(parents=True, exist_ok=True)
        args.snapshot.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for cand in result["candidates"]:
        print(f"{cand['full_name']}@{cand['commit_sha']} (stars={cand['stars']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
