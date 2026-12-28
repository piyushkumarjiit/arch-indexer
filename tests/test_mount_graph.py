"""Tests for pure mount-and-guard composition graph (core.mount_graph)."""

from __future__ import annotations

import random
from dataclasses import dataclass

from arch_indexer.core.mount_graph import MAX_MOUNT_PATHS, ComposedPath, MountGraph


def test_two_parents_independent_prefixes_and_guards() -> None:
    g = MountGraph()
    g.add_guard("rootA", order_pos=10, guard="authA")
    g.add_mount("rootA", "childC", prefix="/v1", prefix_known=True, order_pos=20)
    g.add_mount("rootB", "childC", prefix="/v2", prefix_known=True, order_pos=15)
    g.add_guard("rootB", order_pos=30, guard="lateAuthB")

    paths = g.compose_route("childC", path="/items", order_pos=5)
    assert {(p.full_path, p.prefix_unknown, p.login_decidable, p.guards) for p in paths} == {
        ("/v1/items", False, True, ("authA",)),
        ("/v2/items", False, True, ()),
    }


def test_late_guard_after_route_and_after_mount() -> None:
    g = MountGraph()
    g.add_guard("root", order_pos=10, guard="early")
    g.add_mount("root", "child", prefix="/sub", prefix_known=True, order_pos=20)
    g.add_guard("root", order_pos=30, guard="late")

    before_guard = g.compose_route("root", path="/open", order_pos=5)
    assert [(p.full_path, p.guards) for p in before_guard] == [("/open", ())]

    after_early = g.compose_route("root", path="/mid", order_pos=15)
    assert [(p.full_path, p.guards) for p in after_early] == [("/mid", ("early",))]

    after_late = g.compose_route("root", path="/closed", order_pos=35)
    assert [(p.full_path, p.guards) for p in after_late] == [("/closed", ("early", "late"))]

    child_paths = g.compose_route("child", path="/items", order_pos=1)
    assert [(p.full_path, p.guards) for p in child_paths] == [("/sub/items", ("early",))]


def test_unknown_beginning_never_dropped_and_never_complete() -> None:
    g = MountGraph()
    g.add_guard("root", order_pos=1, guard="rootAuth")
    g.add_mount("root", "dyn", prefix=None, prefix_known=False, order_pos=10)
    g.add_mount("dyn", "leaf", prefix="/v1", prefix_known=True, order_pos=5)

    paths = g.compose_route("leaf", path="/users", order_pos=20)
    assert len(paths) == 1
    p = paths[0]
    assert p.full_path == "/v1/users"
    assert p.prefix_unknown is True
    assert p.guards == ("rootAuth",)

    g2 = MountGraph()
    g2.mark_unknown_parent("struct_field_router")
    p2 = g2.compose_route("struct_field_router", path="/users", order_pos=10)
    assert len(p2) == 1
    assert p2[0].full_path == "/users"
    assert p2[0].prefix_unknown is True
    assert p2[0].login_decidable is False


def test_unknown_parent_on_node_with_known_incoming_mount_emits_both() -> None:
    # Target node has both a known parent and an unknown parent.
    g = MountGraph()
    g.add_guard("root", order_pos=1, guard="rootAuth")
    g.add_mount("root", "sub", prefix="/api", prefix_known=True, order_pos=5)
    g.mark_unknown_parent("sub")

    direct = g.compose_route("sub", path="/users", order_pos=10)
    assert {(p.full_path, p.prefix_unknown, p.login_decidable, p.guards) for p in direct} == {
        ("/api/users", False, True, ("rootAuth",)),
        ("/users", True, False, ()),
    }

    # Intermediate ancestor has both a known parent and an unknown parent.
    g.add_guard("sub", order_pos=2, guard="subAuth")
    g.add_mount("sub", "leaf", prefix="/v1", prefix_known=True, order_pos=8)
    nested = g.compose_route("leaf", path="/items", order_pos=3)
    assert {(p.full_path, p.prefix_unknown, p.login_decidable, p.guards) for p in nested} == {
        ("/api/v1/items", False, True, ("rootAuth", "subAuth")),
        ("/v1/items", True, False, ("subAuth",)),
    }


def test_cycle_terminates_and_marks_unknown_and_undecidable() -> None:
    g = MountGraph()
    g.add_mount("a", "b", prefix="/x", prefix_known=True, order_pos=1)
    g.add_mount("b", "a", prefix="/y", prefix_known=True, order_pos=2)

    cyc = g.compose_route("a", path="/z", order_pos=3)
    assert len(cyc) >= 1
    assert all(p.prefix_unknown and not p.login_decidable and p.cycle_detected for p in cyc)

    g_self = MountGraph()
    g_self.add_mount("s", "s", prefix="/loop", prefix_known=True, order_pos=1)
    self_cyc = g_self.compose_route("s", path="/z", order_pos=2)
    assert len(self_cyc) == 1
    assert self_cyc[0].prefix_unknown is True
    assert self_cyc[0].login_decidable is False
    assert self_cyc[0].cycle_detected is True

    g_mixed = MountGraph()
    g_mixed.add_mount("root", "a", prefix="/ok", prefix_known=True, order_pos=1)
    g_mixed.add_mount("a", "b", prefix="/x", prefix_known=True, order_pos=2)
    g_mixed.add_mount("b", "a", prefix="/y", prefix_known=True, order_pos=3)
    mixed = g_mixed.compose_route("a", path="/z", order_pos=4)
    ok_paths = [p for p in mixed if not p.prefix_unknown]
    bad_paths = [p for p in mixed if p.prefix_unknown]
    assert [(p.full_path, p.login_decidable) for p in ok_paths] == [("/ok/z", True)]
    assert len(bad_paths) >= 1
    assert all(not p.login_decidable and p.cycle_detected for p in bad_paths)


def test_same_variable_name_in_two_scopes_does_not_collide() -> None:
    g = MountGraph()
    scope_a = ("routes.go", "funcA", 10, "r")
    scope_b = ("routes.go", "funcB", 80, "r")
    root = ("main.go", "main", 5, "app")

    g.add_guard(scope_a, order_pos=15, guard="authA")
    g.add_mount(root, scope_a, prefix="/alpha", prefix_known=True, order_pos=20)
    g.add_mount(root, scope_b, prefix="/beta", prefix_known=True, order_pos=30)

    paths_a = g.compose_route(scope_a, path="/items", order_pos=25)
    paths_b = g.compose_route(scope_b, path="/items", order_pos=90)
    assert [(p.full_path, p.guards) for p in paths_a] == [("/alpha/items", ("authA",))]
    assert [(p.full_path, p.guards) for p in paths_b] == [("/beta/items", ())]


def test_cap_on_number_of_paths_marks_unknown_and_undecidable() -> None:
    g = MountGraph(max_paths=4)
    # 4 layers of 2 parallel edges => 16 distinct paths > cap of 4
    layers = ["n0", "n1", "n2", "n3", "n4"]
    for idx in range(len(layers) - 1):
        parent, child = layers[idx], layers[idx + 1]
        g.add_mount(parent, child, prefix=f"/a{idx}", prefix_known=True, order_pos=1)
        g.add_mount(parent, child, prefix=f"/b{idx}", prefix_known=True, order_pos=2)

    paths = g.compose_route("n4", path="/end", order_pos=10)
    assert 1 <= len(paths) <= 4
    assert all(p.prefix_unknown and not p.login_decidable and p.capped for p in paths)
    assert MAX_MOUNT_PATHS == 16


def test_child_escapes_guards_to_parent_fastify_plugin() -> None:
    g = MountGraph()
    g.add_guard("parent", order_pos=2, guard="baseGuard")
    g.add_mount("parent", "earlySibling", prefix="/early", prefix_known=True, order_pos=4)
    # fastify-plugin breaks encapsulation: its guards escape upward to parent at pos 10
    g.add_mount(
        "parent",
        "fpPlugin",
        prefix="",
        prefix_known=True,
        order_pos=10,
        escape_guards=True,
    )
    g.add_guard("fpPlugin", order_pos=1, guard="fpAuth")
    g.add_mount(
        "fpPlugin",
        "grandChildFp",
        prefix="",
        prefix_known=True,
        order_pos=2,
        escape_guards=True,
    )
    g.add_guard("grandChildFp", order_pos=1, guard="grandFpAuth")

    g.add_mount("parent", "lateSibling", prefix="/late", prefix_known=True, order_pos=30)

    before_fp = g.compose_route("parent", path="/before", order_pos=5)
    assert [(p.full_path, p.guards) for p in before_fp] == [("/before", ("baseGuard",))]

    after_fp = g.compose_route("parent", path="/after", order_pos=20)
    assert [(p.full_path, p.guards) for p in after_fp] == [
        ("/after", ("baseGuard", "fpAuth", "grandFpAuth"))
    ]

    early_sib = g.compose_route("earlySibling", path="/x", order_pos=1)
    assert [(p.full_path, p.guards) for p in early_sib] == [("/early/x", ("baseGuard",))]

    late_sib = g.compose_route("lateSibling", path="/x", order_pos=1)
    assert [(p.full_path, p.guards) for p in late_sib] == [
        ("/late/x", ("baseGuard", "fpAuth", "grandFpAuth"))
    ]

    inside_fp = g.compose_route("fpPlugin", path="/inside", order_pos=5)
    assert [(p.full_path, p.guards) for p in inside_fp] == [
        ("/inside", ("baseGuard", "fpAuth", "grandFpAuth"))
    ]


def test_guard_attached_to_one_route_only() -> None:
    g = MountGraph()
    g.add_guard("root", order_pos=1, guard="shared")
    g.add_mount("root", "sub", prefix="/api", prefix_known=True, order_pos=10)

    guarded = g.compose_route(
        "root",
        path="/secret",
        order_pos=20,
        route_guards=("routeOnly",),
    )
    unguarded = g.compose_route("root", path="/public", order_pos=25)
    child = g.compose_route("sub", path="/items", order_pos=5)

    assert [(p.full_path, p.guards) for p in guarded] == [("/secret", ("shared", "routeOnly"))]
    assert [(p.full_path, p.guards) for p in unguarded] == [("/public", ("shared",))]
    assert [(p.full_path, p.guards) for p in child] == [("/api/items", ("shared",))]


def test_results_in_fixed_order_regardless_of_input_order() -> None:
    mounts = [
        ("r1", "c", "/a", True, 10, False),
        ("r2", "c", "/b", True, 20, False),
        ("r1", "c", "/c", True, 30, False),
        ("r0", "r1", "/pre", True, 5, False),
    ]
    guards = [
        ("r0", 1, "g0"),
        ("r1", 2, "g1"),
        ("r1", 15, "g2"),
        ("r2", 5, "g3"),
        ("c", 1, "gc"),
    ]

    rng = random.Random(42)
    baseline: list[ComposedPath] | None = None
    for _ in range(15):
        m_perm = list(mounts)
        g_perm = list(guards)
        rng.shuffle(m_perm)
        rng.shuffle(g_perm)
        g = MountGraph()
        for parent, child, prefix, known, pos, esc in m_perm:
            g.add_mount(
                parent,
                child,
                prefix=prefix,
                prefix_known=known,
                order_pos=pos,
                escape_guards=esc,
            )
        for node, pos, guard in g_perm:
            g.add_guard(node, order_pos=pos, guard=guard)
        res = g.compose_route("c", path="/end", order_pos=50, route_guards=("rg",))
        if baseline is None:
            baseline = res
        else:
            assert res == baseline


@dataclass(frozen=True)
class _Edge:
    parent: str
    child: str
    prefix: str | None
    prefix_known: bool
    order_pos: int
    escape_guards: bool


def _forward_simulate_acyclic(
    nodes: list[str],
    edges: list[_Edge],
    guards: list[tuple[str, int, str]],
    unknown_parents: set[str],
    target: str,
    route_path: str,
    route_pos: int,
    route_guards: tuple[str, ...],
) -> set[tuple[str, bool, bool, tuple[str, ...]]]:
    """Independent forward root-to-target execution simulator for acyclic paths."""

    def _join(parts: list[str]) -> str:
        segs = [p.strip("/") for p in parts if p and p.strip("/")]
        return "/" + "/".join(segs) if segs else "/"

    def _execute_node_timeline(
        node: str,
        limit_pos: int | None,
        seen: frozenset[str],
    ) -> list[str]:
        if node in seen:
            return []
        next_seen = seen | {node}
        timeline: list[tuple[int, int, str]] = []
        for gn, gpos, gname in guards:
            if gn == node and (limit_pos is None or gpos < limit_pos):
                timeline.append((gpos, 0, gname))
        for e in edges:
            if (
                e.parent == node
                and e.escape_guards
                and (limit_pos is None or e.order_pos < limit_pos)
            ):
                timeline.append((e.order_pos, 1, e.child))
        timeline.sort()

        active: list[str] = []
        for _pos, kind, name in timeline:
            if kind == 0:
                active.append(name)
            else:
                active.extend(_execute_node_timeline(name, None, next_seen))
        return active

    outgoing: dict[str, list[_Edge]] = {n: [] for n in nodes}
    has_incoming: set[str] = set()
    for e in edges:
        outgoing[e.parent].append(e)
        has_incoming.add(e.child)

    starts = [n for n in nodes if n not in has_incoming or n in unknown_parents]
    results: set[tuple[str, bool, bool, tuple[str, ...]]] = set()

    def _step_forward(
        cur: str,
        visited: frozenset[str],
        parts: list[str],
        prefix_unknown: bool,
        login_decidable: bool,
        active_guards: tuple[str, ...],
    ) -> None:
        if cur == target:
            full_path = _join([*parts, route_path])
            final_guards = (
                active_guards
                + tuple(_execute_node_timeline(target, route_pos, frozenset()))
                + route_guards
            )
            results.add((full_path, prefix_unknown, login_decidable, final_guards))

        for e in outgoing[cur]:
            if e.child in visited:
                continue
            step_guards = active_guards + tuple(
                _execute_node_timeline(cur, e.order_pos, frozenset())
            )
            if e.prefix_known and e.prefix is not None:
                next_parts = [*parts, e.prefix]
                next_unknown = prefix_unknown
            else:
                next_parts = []
                next_unknown = True
            _step_forward(
                e.child,
                visited | {e.child},
                next_parts,
                next_unknown,
                login_decidable,
                step_guards,
            )

    for start in starts:
        is_unknown = start in unknown_parents
        _step_forward(start, frozenset({start}), [], is_unknown, not is_unknown, ())
    return results


def test_randomised_forward_oracle_on_dags_fixed_seed() -> None:
    rng = random.Random(20261228)
    for trial in range(40):
        num_nodes = rng.randint(3, 6)
        nodes = [f"n{i}" for i in range(num_nodes)]
        num_edges = rng.randint(2, 8)
        edges: list[_Edge] = []
        for idx in range(num_edges):
            i = rng.randint(0, num_nodes - 2)
            j = rng.randint(i + 1, num_nodes - 1)
            prefix_known = rng.random() > 0.2
            prefix = f"/p{idx}" if prefix_known else None
            order_pos = rng.randint(1, 50)
            escape_guards = rng.random() < 0.2
            edges.append(_Edge(nodes[i], nodes[j], prefix, prefix_known, order_pos, escape_guards))

        unknown_parents = {n for n in nodes if rng.random() < 0.25}
        num_guards = rng.randint(1, 6)
        guards = [(rng.choice(nodes), rng.randint(1, 50), f"g{idx}") for idx in range(num_guards)]

        target = rng.choice(nodes)
        route_path = "/target"
        route_pos = rng.randint(1, 60)
        route_guards = ("rg",) if rng.random() < 0.5 else ()

        g = MountGraph(max_paths=64)
        for u in unknown_parents:
            g.mark_unknown_parent(u)
        for e in edges:
            g.add_mount(
                e.parent,
                e.child,
                prefix=e.prefix,
                prefix_known=e.prefix_known,
                order_pos=e.order_pos,
                escape_guards=e.escape_guards,
            )
        for gn, gpos, gname in guards:
            g.add_guard(gn, order_pos=gpos, guard=gname)

        actual = {
            (p.full_path, p.prefix_unknown, p.login_decidable, p.guards)
            for p in g.compose_route(
                target,
                path=route_path,
                order_pos=route_pos,
                route_guards=route_guards,
            )
        }
        expected = _forward_simulate_acyclic(
            nodes, edges, guards, unknown_parents, target, route_path, route_pos, route_guards
        )
        assert actual == expected, f"Mismatch on DAG trial {trial}"


def test_randomised_graph_and_ordering_invariants_fixed_seed() -> None:
    rng = random.Random(20261229)
    for trial in range(40):
        num_nodes = rng.randint(3, 5)
        nodes = [f"n{i}" for i in range(num_nodes)]
        num_edges = rng.randint(2, 7)
        edges: list[_Edge] = []
        for idx in range(num_edges):
            parent = rng.choice(nodes)
            child = rng.choice(nodes)
            prefix_known = rng.random() > 0.2
            prefix = f"/p{idx}" if prefix_known else None
            order_pos = rng.randint(1, 50)
            escape_guards = rng.random() < 0.2
            edges.append(_Edge(parent, child, prefix, prefix_known, order_pos, escape_guards))

        unknown_parents = {n for n in nodes if rng.random() < 0.2}
        num_guards = rng.randint(1, 6)
        guards = [(rng.choice(nodes), rng.randint(1, 50), f"g{idx}") for idx in range(num_guards)]
        target = rng.choice(nodes)
        route_path = "/target"
        route_pos = rng.randint(1, 60)
        route_guards = ("rg",) if rng.random() < 0.5 else ()
        max_paths = rng.choice([2, 4, 32])

        g = MountGraph(max_paths=max_paths)
        for u in unknown_parents:
            g.mark_unknown_parent(u)
        for e in edges:
            g.add_mount(
                e.parent,
                e.child,
                prefix=e.prefix,
                prefix_known=e.prefix_known,
                order_pos=e.order_pos,
                escape_guards=e.escape_guards,
            )
        for gn, gpos, gname in guards:
            g.add_guard(gn, order_pos=gpos, guard=gname)

        paths = g.compose_route(
            target,
            path=route_path,
            order_pos=route_pos,
            route_guards=route_guards,
        )
        assert 1 <= len(paths) <= max_paths, f"Path cap violated on trial {trial}"

        edge_pairs = {(e.parent, e.child) for e in edges}
        has_incoming = {e.child for e in edges}
        for p in paths:
            assert p.node_path[-1] == target
            assert len(p.node_path) == len(set(p.node_path))
            for u, v in zip(p.node_path, p.node_path[1:], strict=False):
                assert (u, v) in edge_pairs
            assert p.full_path.startswith("/")
            assert p.full_path.endswith("/target")
            if p.cycle_detected or p.capped:
                assert p.prefix_unknown is True
                assert p.login_decidable is False
            else:
                assert p.node_path[0] not in has_incoming or p.node_path[0] in unknown_parents

        if not any(p.capped for p in paths):
            acyclic_expected = _forward_simulate_acyclic(
                nodes, edges, guards, unknown_parents, target, route_path, route_pos, route_guards
            )
            non_cyclic_actual = {
                (p.full_path, p.prefix_unknown, p.login_decidable, p.guards)
                for p in paths
                if not p.cycle_detected
            }
            assert non_cyclic_actual == acyclic_expected, f"Acyclic mismatch on trial {trial}"

        # Permutation invariance
        shuffled_edges = list(edges)
        shuffled_guards = list(guards)
        rng.shuffle(shuffled_edges)
        rng.shuffle(shuffled_guards)
        g2 = MountGraph(max_paths=max_paths)
        for u in unknown_parents:
            g2.mark_unknown_parent(u)
        for e in shuffled_edges:
            g2.add_mount(
                e.parent,
                e.child,
                prefix=e.prefix,
                prefix_known=e.prefix_known,
                order_pos=e.order_pos,
                escape_guards=e.escape_guards,
            )
        for gn, gpos, gname in shuffled_guards:
            g2.add_guard(gn, order_pos=gpos, guard=gname)
        assert (
            g2.compose_route(
                target, path=route_path, order_pos=route_pos, route_guards=route_guards
            )
            == paths
        )
