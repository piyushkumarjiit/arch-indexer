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


def _brute_force_walk(
    nodes: list[str],
    edges: list[_Edge],
    guards: list[tuple[str, int, str]],
    target: str,
    route_path: str,
    route_pos: int,
    route_guards: tuple[str, ...],
) -> set[tuple[str, bool, bool, tuple[str, ...]]]:
    """Independent brute-force enumerator for small acyclic/cyclic graphs."""

    def _join(parts: list[str]) -> str:
        segs = [p.strip("/") for p in parts if p and p.strip("/")]
        return "/" + "/".join(segs) if segs else "/"

    def _collect_escaped(
        cur: str,
        seen: frozenset[str],
        out: list[tuple[int, str]],
    ) -> None:
        if cur in seen:
            return
        cur_seen = seen | {cur}
        local: list[tuple[int, int, str]] = []
        for gn, gpos, gname in guards:
            if gn == cur:
                local.append((gpos, 0, gname))
        for ce in edges:
            if ce.parent == cur and ce.escape_guards:
                local.append((ce.order_pos, 1, ce.child))
        local.sort(key=lambda x: (x[0], x[1], x[2]))
        for _pos, kind, val in local:
            if kind == 0:
                out.append((len(out), val))
            else:
                _collect_escaped(val, cur_seen, out)

    def _node_guards_before(node: str, limit_pos: int) -> list[str]:
        items: list[tuple[int, int, str]] = []
        for gn, gpos, gname in guards:
            if gn == node and gpos < limit_pos:
                items.append((gpos, 0, gname))
        for e in edges:
            if e.parent == node and e.escape_guards and e.order_pos < limit_pos:
                esc_list: list[tuple[int, str]] = []
                _collect_escaped(e.child, frozenset({node}), esc_list)
                for idx, gname in esc_list:
                    items.append((e.order_pos, idx + 1, gname))
        items.sort()
        return [name for _, _, name in items]

    incoming: dict[str, list[_Edge]] = {n: [] for n in nodes}
    for e in edges:
        incoming[e.child].append(e)

    results: set[tuple[str, bool, bool, tuple[str, ...]]] = set()

    def _walk(
        cur: str,
        next_pos: int,
        visited: frozenset[str],
        rev_edges: list[_Edge],
    ) -> None:
        parents = incoming.get(cur, [])
        if not parents:
            # Reached a root
            path_edges = list(reversed(rev_edges))
            prefix_unknown = any(not e.prefix_known or e.prefix is None for e in path_edges)
            known_parts: list[str] = []
            for e in path_edges:
                if not e.prefix_known or e.prefix is None:
                    known_parts = []
                else:
                    known_parts.append(e.prefix)
            known_parts.append(route_path)
            full_path = _join(known_parts)

            collected_guards: list[str] = []
            for e in path_edges:
                collected_guards.extend(_node_guards_before(e.parent, e.order_pos))
            collected_guards.extend(_node_guards_before(target, route_pos))
            collected_guards.extend(route_guards)
            results.add((full_path, prefix_unknown, True, tuple(collected_guards)))
            return

        for e in parents:
            if e.parent in visited:
                # Cycle
                path_edges = list(reversed(rev_edges))
                known_parts = []
                for pe in path_edges:
                    if not pe.prefix_known or pe.prefix is None:
                        known_parts = []
                    else:
                        known_parts.append(pe.prefix)
                known_parts.append(route_path)
                full_path = _join(known_parts)
                collected_guards = []
                for pe in path_edges:
                    collected_guards.extend(_node_guards_before(pe.parent, pe.order_pos))
                collected_guards.extend(_node_guards_before(target, route_pos))
                collected_guards.extend(route_guards)
                results.add((full_path, True, False, tuple(collected_guards)))
            else:
                _walk(e.parent, e.order_pos, visited | {e.parent}, rev_edges + [e])

    _walk(target, route_pos, frozenset({target}), [])
    return results


def test_randomised_vs_brute_force_walk_fixed_seed() -> None:
    rng = random.Random(20261228)
    for trial in range(40):
        num_nodes = rng.randint(3, 5)
        nodes = [f"n{i}" for i in range(num_nodes)]
        num_edges = rng.randint(2, 6)
        edges: list[_Edge] = []
        for idx in range(num_edges):
            parent = rng.choice(nodes)
            child = rng.choice(nodes)
            prefix_known = rng.random() > 0.2
            prefix = f"/p{idx}" if prefix_known else None
            order_pos = rng.randint(1, 50)
            escape_guards = rng.random() < 0.2
            edges.append(_Edge(parent, child, prefix, prefix_known, order_pos, escape_guards))

        num_guards = rng.randint(1, 6)
        guards: list[tuple[str, int, str]] = []
        for idx in range(num_guards):
            guards.append((rng.choice(nodes), rng.randint(1, 50), f"g{idx}"))

        target = rng.choice(nodes)
        route_path = "/target"
        route_pos = rng.randint(1, 60)
        route_guards = ("rg",) if rng.random() < 0.5 else ()

        g = MountGraph(max_paths=64)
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
        expected = _brute_force_walk(
            nodes, edges, guards, target, route_path, route_pos, route_guards
        )
        assert actual == expected, f"Mismatch on trial {trial}"
