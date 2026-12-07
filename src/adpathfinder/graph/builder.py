"""Builds the NetworkX attack-relationship graph (Module C).

Node ids are distinguished names (or SPNs for delegation targets that
don't resolve to a known object — these are still useful destinations
to show in a path even if we don't have full metadata for them).
"""
from __future__ import annotations

import json

import networkx as nx

from ..models import DomainSnapshot, ObjectType
from ..utils.exceptions import GraphConstructionError
from .relationships import extract_edges

# Edge weight reflects how "cheap" traversing that relationship is for an
# attacker — lower weight = easier hop. Used by shortest-path / weighted
# analysis in Module D. These are documented, adjustable constants, not
# hidden magic numbers.
EDGE_WEIGHTS = {
    "MemberOf": 1.0,
    "GenericAll": 1.0,
    "GenericWrite": 1.5,
    "WriteDacl": 1.2,
    "WriteOwner": 1.2,
    "Owns": 1.2,
    "DCSync": 1.0,
    "ForceChangePassword": 1.0,  # as cheap/direct as GenericAll for an attacker
    "AllowedToDelegate": 2.0,
    "AllowedToActOnBehalfOf": 1.5,
    "AdminTo": 1.0,
    "Contains": 2.5,
}


def build_graph(snapshot: DomainSnapshot) -> nx.DiGraph:
    graph = nx.DiGraph()

    # The domain root (NC head) is always treated as a privileged
    # destination: it is where DCSync rights (DS-Replication-Get-Changes /
    # Get-Changes-All) are actually granted in real AD, and compromise of
    # its ACL is domain-wide by definition. See models.ADDomain.acl and
    # the 2026-11 architecture review notes in relationships.py.
    graph.add_node(
        snapshot.domain.distinguished_name,
        label=snapshot.domain.name,
        object_type=ObjectType.DOMAIN.value,
        is_privileged=True,
    )

    for user in snapshot.users:
        graph.add_node(
            user.distinguished_name,
            label=user.sam_account_name,
            object_type=ObjectType.USER.value,
            enabled=user.enabled,
            is_privileged=bool(user.admin_count),
        )
    for group in snapshot.groups:
        graph.add_node(
            group.distinguished_name,
            label=group.name,
            object_type=ObjectType.GROUP.value,
            is_privileged=group.is_privileged,
        )
    for comp in snapshot.computers:
        graph.add_node(
            comp.distinguished_name,
            label=comp.sam_account_name,
            object_type=ObjectType.COMPUTER.value,
            enabled=comp.enabled,
            is_domain_controller=comp.is_domain_controller,
        )
    for ou in snapshot.ous:
        graph.add_node(
            ou.distinguished_name,
            label=ou.name,
            object_type=ObjectType.OU.value,
        )

    edges = extract_edges(snapshot)
    for edge in edges:
        # Ensure both endpoints exist as nodes even if one side is an
        # unresolved SPN/string reference (delegation targets, mainly) —
        # we still want it visible in the graph/paths output.
        if edge.source not in graph:
            graph.add_node(edge.source, label=edge.source, object_type="Unknown")
        if edge.target not in graph:
            graph.add_node(edge.target, label=edge.target, object_type="Unknown")

        weight = EDGE_WEIGHTS.get(edge.edge_type.value, 2.0)
        # Preserve multiple distinct relationships between the same pair by
        # keying on (edge_type) in the edge's attribute dict rather than
        # overwriting — MultiDiGraph would be the "purer" structure, but a
        # DiGraph with an `edges` list attribute keeps path_analyzer simpler
        # while still never discarding evidence.
        if graph.has_edge(edge.source, edge.target):
            existing = graph.edges[edge.source, edge.target]
            existing.setdefault("relations", []).append(
                {"edge_type": edge.edge_type.value, "evidence": edge.evidence, "confidence": edge.confidence.value}
            )
            existing["weight"] = min(existing["weight"], weight)
        else:
            graph.add_edge(
                edge.source,
                edge.target,
                weight=weight,
                relations=[{"edge_type": edge.edge_type.value, "evidence": edge.evidence, "confidence": edge.confidence.value}],
            )

    return graph


def detect_cycles(graph: "nx.DiGraph") -> list[list[str]]:
    """Returns a list of simple cycles (as lists of node ids). Cycles are
    interesting in an AD graph mainly as a sign of circular nested-group
    misconfiguration or mutual-admin relationships worth a human look."""
    try:
        return [cycle for cycle in nx.simple_cycles(graph) if len(cycle) > 1]
    except Exception as exc:  # pragma: no cover - defensive
        raise GraphConstructionError(f"Cycle detection failed: {exc}") from exc


def privileged_destination_nodes(graph: "nx.DiGraph") -> list[str]:
    return [n for n, data in graph.nodes(data=True) if data.get("is_privileged") or data.get("is_domain_controller")]


def export_json(graph: "nx.DiGraph", path: str) -> None:
    data = nx.node_link_data(graph, edges="links")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, default=str)


def export_graphml(graph: "nx.DiGraph", path: str) -> None:
    # GraphML can't serialize list/dict edge attributes directly — flatten.
    export_graph = graph.copy()
    for _, _, data in export_graph.edges(data=True):
        if "relations" in data:
            data["relations"] = json.dumps(data["relations"], default=str)
    for _, data in export_graph.nodes(data=True):
        for key, value in list(data.items()):
            if isinstance(value, (list, dict)):
                data[key] = json.dumps(value, default=str)
    nx.write_graphml(export_graph, path)


def filter_graph(graph: "nx.DiGraph", object_types: list[str] | None = None) -> "nx.DiGraph":
    if not object_types:
        return graph
    keep = {n for n, d in graph.nodes(data=True) if d.get("object_type") in object_types}
    return graph.subgraph(keep).copy()
