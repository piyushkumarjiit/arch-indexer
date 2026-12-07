from __future__ import annotations

import hashlib
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

_CONFIG_OVERRIDE_PATH: Path | None = None


@contextmanager
def config_override(path: Path | str | None) -> Iterator[None]:
    """Temporarily override the repository ``.arch-indexer.toml`` path process-wide."""
    global _CONFIG_OVERRIDE_PATH
    prev = _CONFIG_OVERRIDE_PATH
    _CONFIG_OVERRIDE_PATH = (
        Path(path).expanduser().resolve() if path is not None and str(path) != "" else None
    )
    try:
        yield
    finally:
        _CONFIG_OVERRIDE_PATH = prev


def resolve_repo_config_path(repo_path: Path | str, config_path: Path | str | None = None) -> Path:
    """Resolve the ``.arch-indexer.toml`` path for a repository.

    Precedence:
    1. Explicit ``config_path`` argument
    2. Process-level ``config_override(...)`` (CLI ``--config``)
    3. ``ARCH_INDEXER_CONFIG`` environment variable
    4. ``<repo_path>/.arch-indexer.toml``
    """
    if config_path is not None and str(config_path) != "":
        return Path(config_path).expanduser().resolve()
    if _CONFIG_OVERRIDE_PATH is not None:
        return _CONFIG_OVERRIDE_PATH
    env_cfg = os.environ.get("ARCH_INDEXER_CONFIG")
    if env_cfg:
        return Path(env_cfg).expanduser().resolve()
    return Path(repo_path) / ".arch-indexer.toml"


# Default memory, timeout, and worker configuration values (spec section 4.4 & 7.1)
DEFAULT_NODE_MAX_HEAP_MB: int = 2048
DEFAULT_JVM_MAX_HEAP_MB: int = 2048
DEFAULT_UNIT_TIMEOUT_SEC: int = 300
DEFAULT_MAX_PARALLEL_UNITS: int = 1
DEFAULT_CHUNK_FILES: int = 250
DEFAULT_DOCS_DIR: str = "docs"

# Planner defaults (spec section 7.1)
DEFAULT_MAX_LINES_PER_WORKER: int = 15000
DEFAULT_MAX_SYMBOLS_PER_WORKER: int = 800
DEFAULT_MAX_SECTIONS_PER_WORKER: int = 3

# Diagram limits (spec Disagreements 3)
DEFAULT_MAX_DIAGRAM_NODES: int = 35
DEFAULT_MAX_DIAGRAM_EDGES: int = 60


def get_cache_dir(cache_dir_override: str | Path | None = None) -> Path:
    """Resolve the arch-indexer cache directory root.

    Resolution order:
    1. Explicit override (e.g. CLI argument --cache-dir)
    2. ARCH_INDEXER_CACHE environment variable
    3. XDG_CACHE_HOME/arch-indexer if XDG_CACHE_HOME is set
    4. ~/.cache/arch-indexer default
    """
    if cache_dir_override is not None:
        return Path(cache_dir_override).expanduser().resolve()

    env_cache = os.environ.get("ARCH_INDEXER_CACHE")
    if env_cache:
        return Path(env_cache).expanduser().resolve()

    xdg_cache = os.environ.get("XDG_CACHE_HOME")
    if xdg_cache:
        return (Path(xdg_cache) / "arch-indexer").expanduser().resolve()

    return (Path.home() / ".cache" / "arch-indexer").resolve()


def validate_cache_dir(cache_dir: str | Path | None = None) -> None:
    """Reject a cache root that exists but is not a directory."""
    if cache_dir is None:
        return
    cache_root = get_cache_dir(cache_dir)
    if cache_root.exists() and not cache_root.is_dir():
        raise ValueError(f"Cache directory '{cache_dir}' is not a directory")


def get_repo_cache_id(repo_path: str | Path) -> str:
    """Compute per-repo cache ID: sha256(realpath(repo))[:16]."""
    real_path = os.path.realpath(os.path.expanduser(str(repo_path)))
    return hashlib.sha256(real_path.encode("utf-8")).hexdigest()[:16]


def get_tools_dir(cache_dir_override: str | Path | None = None) -> Path:
    """Path to <cache>/tools/ directory."""
    return get_cache_dir(cache_dir_override) / "tools"


def get_node_tools_dir(cache_dir_override: str | Path | None = None) -> Path:
    """Path to <cache>/tools/node/ directory."""
    return get_tools_dir(cache_dir_override) / "node"


def get_java_tools_dir(cache_dir_override: str | Path | None = None) -> Path:
    """Path to <cache>/tools/java/ directory."""
    return get_tools_dir(cache_dir_override) / "java"


def get_go_tools_dir(cache_dir_override: str | Path | None = None) -> Path:
    """Path to <cache>/tools/go/ directory."""
    return get_tools_dir(cache_dir_override) / "go"


def get_dataflow_tools_dir(cache_dir_override: str | Path | None = None) -> Path:
    """Path to <cache>/tools/dataflow/ directory."""
    return get_tools_dir(cache_dir_override) / "dataflow"


def get_runtimes_dir(cache_dir_override: str | Path | None = None) -> Path:
    """Path to <cache>/runtimes/ (portable JDK/Maven/Gradle downloaded by --fetch-runtime)."""
    return get_cache_dir(cache_dir_override) / "runtimes"


def get_manifest_lock_path(cache_dir_override: str | Path | None = None) -> Path:
    """Path to <cache>/tools/manifest.lock.json."""
    return get_tools_dir(cache_dir_override) / "manifest.lock.json"


def get_node_heap_mb(override: int | None = None) -> int:
    """Resolve Node max heap size in MB (flag override or ARCH_INDEXER_NODE_HEAP_MB)."""
    if override is not None:
        return int(override)
    env_val = os.environ.get("ARCH_INDEXER_NODE_HEAP_MB")
    if env_val:
        try:
            return int(env_val)
        except ValueError:
            pass
    return DEFAULT_NODE_MAX_HEAP_MB


def get_jvm_heap_mb(override: int | None = None) -> int:
    """Resolve JVM max heap size in MB (flag override or ARCH_INDEXER_JVM_HEAP_MB)."""
    if override is not None:
        return int(override)
    env_val = os.environ.get("ARCH_INDEXER_JVM_HEAP_MB")
    if env_val:
        try:
            return int(env_val)
        except ValueError:
            pass
    return DEFAULT_JVM_MAX_HEAP_MB


def _detect_total_mem_mb() -> int | None:
    """Return total physical RAM in MiB when detectable, else None."""
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1]) // 1024
    except OSError:
        pass
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        phys_pages = os.sysconf("SC_PHYS_PAGES")
        if page_size > 0 and phys_pages > 0:
            return int((page_size * phys_pages) // (1024 * 1024))
    except (AttributeError, ValueError, OSError):
        pass
    return None


def _cap_default_heap_mb(
    default_mb: int,
    *,
    max_parallel_units: int = 1,
    total_mem_mb: int | None = None,
) -> int:
    """Cap default Node/JVM heap for 7-31 GB no-swap hosts and parallel workers."""
    mem_mb = total_mem_mb if total_mem_mb is not None else _detect_total_mem_mb()
    if mem_mb is None or mem_mb <= 0:
        return default_mb
    workers = max(1, int(max_parallel_units))
    if mem_mb <= 10240:
        budget_mb = 1024
    elif mem_mb <= 32768:
        budget_mb = 1536
    else:
        budget_mb = default_mb
    per_worker = budget_mb // workers if workers > 1 else budget_mb
    return min(default_mb, max(512, per_worker))


def _resolve_effective_heap_mb(
    default_mb: int,
    env_var: str,
    override: int | None = None,
    *,
    max_parallel_units: int = 1,
    total_mem_mb: int | None = None,
) -> int:
    """Resolve heap MB, honoring explicit override/env or capping defaults for host RAM."""
    if override is not None:
        return int(override)
    env_val = os.environ.get(env_var)
    if env_val:
        try:
            return int(env_val)
        except ValueError:
            pass
    return _cap_default_heap_mb(
        default_mb,
        max_parallel_units=max_parallel_units,
        total_mem_mb=total_mem_mb,
    )


def effective_node_heap_mb(
    override: int | None = None,
    *,
    max_parallel_units: int = 1,
    total_mem_mb: int | None = None,
) -> int:
    """Resolve Node heap MB, capping defaults on 7-31 GB hosts unless explicitly overridden."""
    return _resolve_effective_heap_mb(
        DEFAULT_NODE_MAX_HEAP_MB,
        "ARCH_INDEXER_NODE_HEAP_MB",
        override,
        max_parallel_units=max_parallel_units,
        total_mem_mb=total_mem_mb,
    )


def effective_jvm_heap_mb(
    override: int | None = None,
    *,
    max_parallel_units: int = 1,
    total_mem_mb: int | None = None,
) -> int:
    """Resolve JVM heap MB, capping defaults on 7-31 GB hosts unless explicitly overridden."""
    return _resolve_effective_heap_mb(
        DEFAULT_JVM_MAX_HEAP_MB,
        "ARCH_INDEXER_JVM_HEAP_MB",
        override,
        max_parallel_units=max_parallel_units,
        total_mem_mb=total_mem_mb,
    )


@dataclass
class RepoCachePaths:
    """Cache paths specific to a target repository."""

    repo_id: str
    repo_cache_dir: Path
    index_db: Path
    state_json: Path
    master_index_json: Path
    index_delta_json: Path
    impacted_sections_json: Path
    work_plan_json: Path
    scip_tmp_dir: Path

    @classmethod
    def from_repo(
        cls, repo_path: str | Path, cache_dir_override: str | Path | None = None
    ) -> RepoCachePaths:
        cache_root = get_cache_dir(cache_dir_override)
        repo_id = get_repo_cache_id(repo_path)
        repo_dir = cache_root / "repos" / repo_id
        return cls(
            repo_id=repo_id,
            repo_cache_dir=repo_dir,
            index_db=repo_dir / "index.db",
            state_json=repo_dir / "state.json",
            master_index_json=repo_dir / "master-index.json",
            index_delta_json=repo_dir / "index-delta.json",
            impacted_sections_json=repo_dir / "impacted-sections.json",
            work_plan_json=repo_dir / "work-plan.json",
            scip_tmp_dir=repo_dir / "scip-tmp",
        )

    def ensure_dirs(self) -> None:
        self.repo_cache_dir.mkdir(parents=True, exist_ok=True)
        self.scip_tmp_dir.mkdir(parents=True, exist_ok=True)
