"""Pure, AST-free router mount and ordered-guard composition graph."""

from __future__ import annotations

from collections.abc import Hashable, Sequence
from dataclasses import dataclass
from typing import Any, Generic, TypeVar

NodeId = Hashable
GuardT = TypeVar("GuardT")

MAX_MOUNT_PATHS = 16


def _sort_key(value: Any) -> tuple[str, Any]:
    """Return a deterministic sort key for arbitrary hashable node IDs or guards."""
    if isinstance(value, tuple):
        return ("tuple", tuple(_sort_key(item) for item in value))
    if isinstance(value, (str, int, float, bool)):
        return (type(value).__qualname__, value)
    return (type(value).__qualname__, repr(value))


def _join_paths(parts: Sequence[str]) -> str:
    """Join URL path segments into a normalized leading-slash path."""
    segments = [part.strip("/") for part in parts if part and part.strip("/")]
    return "/" + "/".join(segments) if segments else "/"


@dataclass(frozen=True, slots=True)
class PrefixPart:
    """A single mount prefix segment with explicit known/unknown state."""

    value: str | None
    known: bool = True


@dataclass(frozen=True, slots=True)
class _MountEdge:
    """Directed mount edge from a parent router to a child router."""

    parent: NodeId
    child: NodeId
    prefix: PrefixPart
    order_pos: int
    escape_guards: bool


@dataclass(frozen=True, slots=True)
class _GuardEntry(Generic[GuardT]):
    """Guard registered on a router at a specific registration position."""

    order_pos: int
    guard: GuardT


@dataclass(frozen=True, slots=True)
class ComposedPath(Generic[GuardT]):
    """One resolved root-to-route path with ordered guards and certainty flags."""

    full_path: str
    prefix_unknown: bool
    guards: tuple[GuardT, ...]
    login_decidable: bool = True
    cycle_detected: bool = False
    capped: bool = False
    node_path: tuple[NodeId, ...] = ()


class MountGraph(Generic[GuardT]):
    """Language-agnostic mount and ordered-guard composition graph."""

    def __init__(self, *, max_paths: int = MAX_MOUNT_PATHS) -> None:
        if max_paths < 1:
            raise ValueError("max_paths must be >= 1")
        self._max_paths = max_paths
        self._unknown_parents: set[NodeId] = set()
        self._incoming: dict[NodeId, list[_MountEdge]] = {}
        self._escaping_children: dict[NodeId, list[_MountEdge]] = {}
        self._guards: dict[NodeId, list[_GuardEntry[GuardT]]] = {}

    def mark_unknown_parent(self, node_id: NodeId) -> None:
        """Mark ``node_id`` as having an unreadable parent/creator."""
        self._unknown_parents.add(node_id)

    def has_incoming(self, node_id: NodeId) -> bool:
        """Return whether ``node_id`` has any incoming mount edge."""
        return bool(self._incoming.get(node_id))

    def add_guard(self, node_id: NodeId, *, order_pos: int, guard: GuardT) -> None:
        """Register a guard on ``node_id`` at registration position ``order_pos``."""
        self._guards.setdefault(node_id, []).append(_GuardEntry(order_pos=order_pos, guard=guard))

    def guards_on(self, node_id: NodeId) -> tuple[GuardT, ...]:
        """Return every guard registered directly on ``node_id``, in registration order."""
        entries = sorted(self._guards.get(node_id, ()), key=lambda e: e.order_pos)
        return tuple(entry.guard for entry in entries)

    def clear_guards_where(self, node_id: NodeId, transform: Any) -> None:
        """Transform every guard already registered on ``node_id`` in place."""
        if entries := self._guards.get(node_id):
            self._guards[node_id] = [
                _GuardEntry(order_pos=e.order_pos, guard=transform(e.guard)) for e in entries
            ]

    def add_mount(
        self,
        parent: NodeId,
        child: NodeId,
        *,
        prefix: str | None = "",
        prefix_known: bool = True,
        order_pos: int = 0,
        escape_guards: bool = False,
    ) -> None:
        """Register a mount edge ``parent -> child`` at ``order_pos``."""
        effective_known = prefix_known and prefix is not None
        edge = _MountEdge(
            parent=parent,
            child=child,
            prefix=PrefixPart(value=prefix if effective_known else None, known=effective_known),
            order_pos=order_pos,
            escape_guards=escape_guards,
        )
        self._incoming.setdefault(child, []).append(edge)
        if escape_guards:
            self._escaping_children.setdefault(parent, []).append(edge)

    def _collect_escaped_from(
        self,
        node_id: NodeId,
        visited: frozenset[NodeId],
    ) -> list[GuardT]:
        """Collect all guards from ``node_id`` and its escaping descendants."""
        if node_id in visited:
            return []
        next_visited = visited | {node_id}
        events: list[tuple[int, int, tuple[str, Any], GuardT | _MountEdge]] = []
        for entry in self._guards.get(node_id, ()):
            events.append((entry.order_pos, 0, _sort_key(entry.guard), entry.guard))
        for edge in self._escaping_children.get(node_id, ()):
            events.append((edge.order_pos, 1, _sort_key(edge.child), edge))
        events.sort(key=lambda item: (item[0], item[1], item[2]))

        out: list[GuardT] = []
        for _, kind, _, payload in events:
            if kind == 0:
                out.append(payload)  # type: ignore[arg-type]
            else:
                edge = payload  # type: ignore[assignment]
                out.extend(self._collect_escaped_from(edge.child, next_visited))
        return out

    def _node_guards_before(self, node_id: NodeId, limit_pos: int) -> list[GuardT]:
        """Return ordered guards on ``node_id`` active strictly before ``limit_pos``."""
        events: list[tuple[int, int, tuple[str, Any], GuardT | _MountEdge]] = []
        for entry in self._guards.get(node_id, ()):
            if entry.order_pos < limit_pos:
                events.append((entry.order_pos, 0, _sort_key(entry.guard), entry.guard))
        for edge in self._escaping_children.get(node_id, ()):
            if edge.order_pos < limit_pos:
                events.append((edge.order_pos, 1, _sort_key(edge.child), edge))
        events.sort(key=lambda item: (item[0], item[1], item[2]))

        out: list[GuardT] = []
        for _, kind, _, payload in events:
            if kind == 0:
                out.append(payload)  # type: ignore[arg-type]
            else:
                edge = payload  # type: ignore[assignment]
                out.extend(self._collect_escaped_from(edge.child, frozenset({node_id})))
        return out

    def _sorted_incoming(self, node_id: NodeId) -> list[_MountEdge]:
        edges = self._incoming.get(node_id, ())
        return sorted(
            edges,
            key=lambda e: (
                _sort_key(e.parent),
                e.order_pos,
                e.prefix.value or "",
                e.prefix.known,
                e.escape_guards,
            ),
        )

    def _build_composed_path(
        self,
        rev_edges: list[_MountEdge],
        target: NodeId,
        route_path: str,
        route_pos: int,
        route_guards: Sequence[GuardT],
        *,
        cycle_detected: bool,
        unknown_root: bool,
    ) -> ComposedPath[GuardT]:
        path_edges = list(reversed(rev_edges))
        prefix_unknown = cycle_detected or unknown_root
        known_parts: list[str] = []
        for edge in path_edges:
            if not edge.prefix.known or edge.prefix.value is None:
                prefix_unknown = True
                known_parts = []
            else:
                known_parts.append(edge.prefix.value)
        known_parts.append(route_path)
        full_path = _join_paths(known_parts)

        guards: list[GuardT] = []
        node_chain: list[NodeId] = []
        for edge in path_edges:
            node_chain.append(edge.parent)
            guards.extend(self._node_guards_before(edge.parent, edge.order_pos))
        node_chain.append(target)
        guards.extend(self._node_guards_before(target, route_pos))
        guards.extend(route_guards)

        login_decidable = not cycle_detected and not unknown_root
        return ComposedPath(
            full_path=full_path,
            prefix_unknown=prefix_unknown,
            guards=tuple(guards),
            login_decidable=login_decidable,
            cycle_detected=cycle_detected,
            capped=False,
            node_path=tuple(node_chain),
        )

    def compose_route(
        self,
        node_id: NodeId,
        *,
        path: str = "/",
        order_pos: int = 0,
        route_guards: Sequence[GuardT] = (),
        max_paths: int | None = None,
    ) -> list[ComposedPath[GuardT]]:
        """Return all root-to-route paths for a route registered on ``node_id``."""
        limit = self._max_paths if max_paths is None else max_paths
        if limit < 1:
            raise ValueError("max_paths must be >= 1")

        collected: list[ComposedPath[GuardT]] = []
        capped = False

        def _walk(
            cur: NodeId,
            visited: frozenset[NodeId],
            rev_edges: list[_MountEdge],
        ) -> None:
            nonlocal capped
            if capped:
                return
            parents = self._sorted_incoming(cur)
            if cur in self._unknown_parents or not parents:
                if len(collected) >= limit:
                    capped = True
                    return
                collected.append(
                    self._build_composed_path(
                        rev_edges,
                        node_id,
                        path,
                        order_pos,
                        route_guards,
                        cycle_detected=False,
                        unknown_root=cur in self._unknown_parents,
                    )
                )
            if not parents:
                return

            for edge in parents:
                if capped:
                    return
                if edge.parent in visited:
                    if len(collected) >= limit:
                        capped = True
                        return
                    collected.append(
                        self._build_composed_path(
                            rev_edges,
                            node_id,
                            path,
                            order_pos,
                            route_guards,
                            cycle_detected=True,
                            unknown_root=False,
                        )
                    )
                else:
                    _walk(edge.parent, visited | {edge.parent}, [*rev_edges, edge])

        _walk(node_id, frozenset({node_id}), [])

        if capped:
            collected = [
                ComposedPath(
                    full_path=item.full_path,
                    prefix_unknown=True,
                    guards=item.guards,
                    login_decidable=False,
                    cycle_detected=item.cycle_detected,
                    capped=True,
                    node_path=item.node_path,
                )
                for item in collected
            ]

        collected.sort(
            key=lambda p: (
                p.full_path,
                p.prefix_unknown,
                p.login_decidable,
                p.cycle_detected,
                p.capped,
                tuple(_sort_key(g) for g in p.guards),
                tuple(_sort_key(n) for n in p.node_path),
            )
        )
        return collected
