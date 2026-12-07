"""Interactive attack-path visualization using PyVis (spec Module C/F)."""
from __future__ import annotations

from pathlib import Path

import networkx as nx

from ..utils.exceptions import ReportGenerationError

COLOR_BY_TYPE = {
    "User": "#38bdf8",
    "Group": "#a78bfa",
    "Computer": "#34d399",
    "OrganizationalUnit": "#fbbf24",
    "Domain": "#f472b6",
    "Unknown": "#64748b",
}


def export_interactive_html(graph: nx.DiGraph, output_path: str, highlight_nodes: list[str] | None = None) -> str:
    try:
        from pyvis.network import Network
    except ImportError as exc:
        raise ReportGenerationError("pyvis is not installed — run `pip install pyvis`.") from exc

    net = Network(height="800px", width="100%", directed=True, bgcolor="#0f172a", font_color="#e2e8f0")
    net.barnes_hut(gravity=-8000, spring_length=120)
    highlight = set(highlight_nodes or [])

    for node, data in graph.nodes(data=True):
        obj_type = data.get("object_type", "Unknown")
        color = COLOR_BY_TYPE.get(obj_type, COLOR_BY_TYPE["Unknown"])
        size = 25 if (data.get("is_privileged") or data.get("is_domain_controller")) else 14
        if node in highlight:
            size += 10
        net.add_node(
            node,
            label=data.get("label", node),
            title=f"{obj_type}: {data.get('label', node)}",
            color=color,
            size=size,
        )

    for u, v, data in graph.edges(data=True):
        relations = data.get("relations", [])
        edge_types = ", ".join(sorted({r["edge_type"] for r in relations})) or "Unknown"
        net.add_edge(u, v, title=edge_types, label=edge_types if len(relations) <= 2 else f"{len(relations)} relations")

    try:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        net.write_html(str(out), notebook=False, open_browser=False)
    except Exception as exc:
        raise ReportGenerationError(f"Failed to export interactive graph: {exc}") from exc
    return str(out)
