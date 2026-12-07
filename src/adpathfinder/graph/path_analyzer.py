"""Attack Path Analysis Engine (Module D).

Finds and ranks paths from a chosen low-privileged identity to a
sensitive target (a privileged group, a domain controller, or any
named node) across the relationship graph built in builder.py.

Every AttackPath produced carries, per hop, the exact confirmed
relationship and evidence string that edge was built from (see
relationships.py) — nothing here invents a relationship that wasn't
already in the graph. What this module *does* add on top of the raw
graph is: ranking, a risk score (via scoring/risk_engine.py), and the
explicit distinction between "this is a graph path" and "this is an
attacker-exploitable escalation" — a path is treated as confirmed/
exploitable, rather than merely-structural/informational, when at least
one hop's edge_type is in EXPLOITABLE_EDGE_TYPES, OR when the path's
final hop is direct MemberOf membership into a privileged destination.

That second condition matters and is not an edge case: membership into a
privileged group IS the compromise, in full, immediately, regardless of
which AD mechanism established that membership. The earlier version of
this module treated every MemberOf hop as "merely structural," which
produced a real false-negative-by-mislabeling — a path ending in direct
(e.g. primaryGroupID-based "hidden admin") membership in Domain Admins
was being reported as "Informational," as if it were only a stepping
stone requiring further exploitation, when in fact the source already
holds full Domain Admin privileges with nothing further required. A
MemberOf hop onto a NON-privileged intermediate group is still correctly
treated as merely structural — the distinction is about the destination
of that specific hop, not the edge type in isolation.
"""
from __future__ import annotations

import networkx as nx

from ..models import AttackPath, AttackPathHop, Confidence, EdgeType, Severity
from ..scoring.risk_engine import score_path
from ..utils.exceptions import PathAnalysisError

# Edge types that represent a genuine privilege-escalation primitive an
# attacker could exploit. MemberOf/Contains are structural — they explain
# *why* a destination is reachable but membership alone in a non-privileged
# group isn't itself an escalation step.
EXPLOITABLE_EDGE_TYPES = {
    EdgeType.GENERIC_ALL,
    EdgeType.GENERIC_WRITE,
    EdgeType.WRITE_DACL,
    EdgeType.WRITE_OWNER,
    EdgeType.OWNS,
    EdgeType.DCSYNC,
    EdgeType.FORCE_CHANGE_PASSWORD,
    EdgeType.ADMIN_TO,
    EdgeType.ALLOWED_TO_DELEGATE,
    EdgeType.ALLOWED_TO_ACT_ON_BEHALF_OF,
}


def _edge_relations(graph: nx.DiGraph, u: str, v: str) -> list[dict]:
    return graph.edges[u, v].get("relations", [])


def _best_relation(relations: list[dict]) -> dict:
    """When an edge pair has multiple relationship types recorded, pick the
    one most relevant to display as the hop's primary label — prefer an
    exploitable type over a structural one."""
    for rel in relations:
        if rel["edge_type"] in {e.value for e in EXPLOITABLE_EDGE_TYPES}:
            return rel
    return relations[0] if relations else {"edge_type": "Unknown", "evidence": "", "confidence": "Possible"}


def _node_label(graph: nx.DiGraph, node: str) -> str:
    return graph.nodes.get(node, {}).get("label", node)


def _build_attack_path(graph: nx.DiGraph, node_path: list[str], path_id: str) -> AttackPath:
    hops: list[AttackPathHop] = []
    for u, v in zip(node_path, node_path[1:]):
        if not graph.has_edge(u, v):
            raise PathAnalysisError(f"Graph is missing expected edge {u} -> {v}")
        relations = _edge_relations(graph, u, v)
        rel = _best_relation(relations)
        try:
            edge_type = EdgeType(rel["edge_type"])
        except ValueError:
            # Unrecognized edge-type string (e.g. a future type this build
            # doesn't know about yet) — fall back to the weakest
            # (structural) interpretation rather than raising, and rely on
            # the hop's confidence/evidence fields to still surface what
            # was actually found. Using EdgeType(...) directly (rather than
            # the enum's private _value2member_map_) keeps this on the
            # public Enum API.
            edge_type = EdgeType.MEMBER_OF
        hops.append(
            AttackPathHop(
                source=u,
                source_name=_node_label(graph, u),
                target=v,
                target_name=_node_label(graph, v),
                edge_type=edge_type,
                evidence=rel.get("evidence", ""),
                confidence=Confidence(rel.get("confidence", "Possible")),
            )
        )

    risk_score, severity = score_path(graph, hops)

    has_exploitable_hop = any(h.edge_type in EXPLOITABLE_EDGE_TYPES for h in hops)

    last_hop = hops[-1]
    destination_data = graph.nodes.get(node_path[-1], {})
    destination_is_privileged = bool(
        destination_data.get("is_privileged") or destination_data.get("is_domain_controller")
    )
    is_direct_privileged_membership = (
        last_hop.edge_type == EdgeType.MEMBER_OF and destination_is_privileged
    )

    confirmed_realized_privilege = has_exploitable_hop or is_direct_privileged_membership
    confidence = Confidence.CONFIRMED if all(h.confidence == Confidence.CONFIRMED for h in hops) else Confidence.LIKELY

    explanation = (
        f"Path traverses {len(hops)} relationship(s) from "
        f"'{_node_label(graph, node_path[0])}' to '{_node_label(graph, node_path[-1])}'. "
    )
    if is_direct_privileged_membership:
        explanation += (
            f"The final hop is direct membership in the privileged group "
            f"'{_node_label(graph, node_path[-1])}' — this is not a stepping stone requiring "
            f"further exploitation, it is the full compromise, already realized, regardless of "
            f"which Active Directory mechanism established that membership."
        )
    elif has_exploitable_hop:
        explanation += (
            "At least one hop is a privilege-granting relationship (not merely group "
            "membership), meaning this path represents a plausible escalation route "
            "rather than just structural reachability."
        )
    else:
        explanation += (
            "All hops are structural (group membership into non-privileged groups) "
            "relationships. This shows reachability in the directory's own structure but is "
            "not, by itself, evidence of an exploitable escalation — treat as informational."
        )

    return AttackPath(
        path_id=path_id,
        source=node_path[0],
        source_name=_node_label(graph, node_path[0]),
        destination=node_path[-1],
        destination_name=_node_label(graph, node_path[-1]),
        hops=hops,
        risk_score=risk_score,
        severity=severity if confirmed_realized_privilege else Severity.INFORMATIONAL,
        confidence=confidence,
        explanation=explanation,
    )


def shortest_path(graph: nx.DiGraph, source: str, target: str, weighted: bool = True) -> AttackPath | None:
    if source not in graph:
        raise PathAnalysisError(f"Source node not found in graph: {source}")
    if target not in graph:
        raise PathAnalysisError(f"Target node not found in graph: {target}")
    try:
        if weighted:
            node_path = nx.shortest_path(graph, source, target, weight="weight")
        else:
            node_path = nx.shortest_path(graph, source, target)
    except nx.NetworkXNoPath:
        return None
    return _build_attack_path(graph, node_path, path_id=f"PATH-{source}->{target}-shortest")


def all_paths(
    graph: nx.DiGraph,
    source: str,
    target: str,
    max_length: int = 8,
    max_paths: int = 15,
) -> list[AttackPath]:
    """Multiple alternative path identification, ranked by risk score
    descending. Caps path length and count to keep this tractable on
    dense graphs (simple_paths is exponential in the worst case)."""
    if source not in graph:
        raise PathAnalysisError(f"Source node not found in graph: {source}")
    if target not in graph:
        raise PathAnalysisError(f"Target node not found in graph: {target}")

    results: list[AttackPath] = []
    try:
        generator = nx.all_simple_paths(graph, source, target, cutoff=max_length)
        for i, node_path in enumerate(generator):
            if i >= max_paths * 4:  # safety valve on generator exhaustion for dense graphs
                break
            results.append(_build_attack_path(graph, node_path, path_id=f"PATH-{source}->{target}-{i}"))
    except nx.NodeNotFound as exc:
        raise PathAnalysisError(str(exc)) from exc

    results.sort(key=lambda p: p.risk_score, reverse=True)
    return results[:max_paths]


def reachable_privileged_targets(graph: nx.DiGraph, source: str, privileged_nodes: list[str]) -> list[AttackPath]:
    """Privileged-group reachability analysis: for a given source, find
    the best (lowest-weight) path to each privileged destination that is
    actually reachable."""
    if source not in graph:
        raise PathAnalysisError(f"Source node not found in graph: {source}")

    out: list[AttackPath] = []
    for target in privileged_nodes:
        if target == source or target not in graph:
            continue
        path = shortest_path(graph, source, target, weighted=True)
        if path is not None:
            out.append(path)
    out.sort(key=lambda p: p.risk_score, reverse=True)
    return out


def single_points_of_escalation(graph: nx.DiGraph, privileged_nodes: list[str]) -> list[str]:
    """Identifies nodes that sit on EVERY path from some reachable
    low-privilege source to a privileged node — i.e. articulation-style
    choke points whose compromise alone grants escalation, and whose
    remediation would break the most paths at once.

    Implemented via articulation points of the undirected projection,
    intersected with nodes that actually have in-edges from exploitable
    relationship types (so we don't flag incidental structural nodes).
    """
    undirected = graph.to_undirected()
    try:
        articulation_points = set(nx.articulation_points(undirected))
    except Exception:
        return []

    exploitable_edge_values = {e.value for e in EXPLOITABLE_EDGE_TYPES}
    choke_points = []
    for node in articulation_points:
        in_edges = graph.in_edges(node, data=True)
        if any(
            rel["edge_type"] in exploitable_edge_values
            for _, _, data in in_edges
            for rel in data.get("relations", [])
        ):
            choke_points.append(node)
    return choke_points


def high_value_intermediates(graph: nx.DiGraph, paths: list[AttackPath]) -> list[tuple[str, int]]:
    """Counts how many distinct ranked paths pass through each
    intermediate node — nodes appearing across many paths are
    high-value remediation targets (fix one thing, break many paths)."""
    counts: dict[str, int] = {}
    for path in paths:
        intermediates = {hop.source for hop in path.hops[1:]} | {hop.target for hop in path.hops[:-1]}
        for node in intermediates:
            counts[node] = counts.get(node, 0) + 1
    return sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
