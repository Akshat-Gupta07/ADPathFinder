"""ADPathFinder CLI.

Commands: collect, analyze, graph, paths, report, validate, version.

Design intent: every command that produces data writes it to a plain
JSON file on disk, and every downstream command reads from that file.
This is what makes offline analysis (spec section 6) the default mode
rather than a bolt-on — `analyze`, `graph`, `paths`, and `report` never
need network access once `collect` has run once.
"""
from __future__ import annotations

import getpass
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import load_detection_rules, load_settings
from .detectors.registry import run_all_detectors
from .graph.builder import build_graph, detect_cycles, export_graphml, export_json, privileged_destination_nodes
from .graph.path_analyzer import all_paths, reachable_privileged_targets, shortest_path, single_points_of_escalation
from .models import DomainSnapshot
from .reporting.graph_viz import export_interactive_html
from .reporting.html_report import generate_html_report
from .reporting.json_report import generate_json_report, generate_markdown_report
from .utils.exceptions import ADPathFinderError
from .utils.logging import configure_logging
from .utils.validation import enforce_scope

app = typer.Typer(
    name="adpathfinder",
    help="Enterprise Active Directory Attack Path Analyzer — authorized, read-only AD security assessment.",
    add_completion=False,
)
console = Console()
err_console = Console(stderr=True)


def _load_snapshot(input_path: str) -> DomainSnapshot:
    path = Path(input_path)
    if not path.exists():
        err_console.print(f"[bold red]Error:[/bold red] input file not found: {input_path}")
        raise typer.Exit(code=1)
    try:
        return DomainSnapshot.model_validate_json(path.read_text(encoding="utf-8"))
    except Exception as exc:
        err_console.print(f"[bold red]Error:[/bold red] could not parse domain data: {exc}")
        raise typer.Exit(code=1)


@app.command()
def version() -> None:
    """Show the ADPathFinder version."""
    console.print(f"ADPathFinder v{__version__}")


@app.command()
def collect(
    domain: str = typer.Option(..., "--domain", help="FQDN of the target domain (e.g. lab.local)."),
    server: str = typer.Option(..., "--server", help="LDAP server / domain controller address."),
    username: str = typer.Option(..., "--username", help="Username for authenticated bind (no domain prefix)."),
    auth: str = typer.Option("ldap", "--auth", help="Auth method: ldap (simple), ntlm, or kerberos."),
    port: int | None = typer.Option(None, "--port", help="LDAP port (default 389, or 636 with --ssl)."),
    ssl: bool = typer.Option(False, "--ssl", help="Use LDAPS."),
    output: str = typer.Option("./data/domain.json", "--output", help="Where to write the collected snapshot."),
    force: bool = typer.Option(False, "--force", help="Bypass the authorized-scope guard."),
    timeout: int = typer.Option(10, "--timeout", help="LDAP connection timeout in seconds."),
) -> None:
    """Enumerate an Active Directory domain over LDAP (read-only) and
    write a DomainSnapshot JSON file for offline analysis."""
    settings = load_settings()
    configure_logging(settings.logging.level, settings.logging.log_file)

    try:
        enforce_scope(domain, settings.scope.authorized_domain, force=force)
    except ADPathFinderError as exc:
        err_console.print(f"[bold red]Scope error:[/bold red] {exc}")
        raise typer.Exit(code=2)

    if settings.scope.authorized_domain is None:
        err_console.print(
            "[yellow]Warning:[/yellow] no authorized_domain configured in config/settings.yaml — "
            "scope guard is not restricting this run."
        )

    auth_method = {"ldap": "simple", "ntlm": "ntlm", "kerberos": "kerberos"}.get(auth, auth)
    resolved_port = port if port is not None else (settings.ldap.ldaps_port if ssl else settings.ldap.port)

    password = getpass.getpass(f"Password for {username}@{domain}: ") if auth_method != "kerberos" else None

    from .collectors.domain_collector import collect_domain_snapshot

    console.print(f"[cyan]Connecting to {server} ({domain}) using {auth_method} auth...[/cyan]")
    try:
        snapshot = collect_domain_snapshot(
            server=server,
            domain=domain,
            username=username,
            password=password,
            port=resolved_port,
            use_ssl=ssl,
            auth_method=auth_method,
            timeout_seconds=timeout,
            page_size=settings.ldap.page_size,
        )
    except ADPathFinderError as exc:
        err_console.print(f"[bold red]Collection failed:[/bold red] {exc}")
        raise typer.Exit(code=1)
    finally:
        del password  # best-effort: drop the reference promptly

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(snapshot.model_dump_json(indent=2), encoding="utf-8")

    console.print(
        f"[green]Collected[/green] {len(snapshot.users)} users, {len(snapshot.groups)} groups, "
        f"{len(snapshot.computers)} computers -> {out_path}"
    )
    if snapshot.collection_notes:
        console.print(f"[yellow]{len(snapshot.collection_notes)} collection note(s) — see snapshot file.[/yellow]")


@app.command()
def analyze(
    input: str = typer.Option(..., "--input", help="Path to a DomainSnapshot JSON file."),
    output: str = typer.Option("./data/findings.json", "--output", help="Where to write findings JSON."),
) -> None:
    """Run all security misconfiguration detectors against a collected
    (or synthetic) domain snapshot."""
    settings = load_settings()
    configure_logging(settings.logging.level, settings.logging.log_file)
    rules = load_detection_rules()

    snapshot = _load_snapshot(input)
    findings = run_all_detectors(snapshot, rules)

    table = Table(title=f"Findings for {snapshot.domain.name}")
    table.add_column("Severity")
    table.add_column("Title")
    table.add_column("Detector")
    for f in findings[:50]:
        table.add_row(f.severity.value, f.title, f.detector)
    console.print(table)
    if len(findings) > 50:
        console.print(f"... and {len(findings) - 50} more (see {output})")

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        "[" + ",".join(f.model_dump_json() for f in findings) + "]", encoding="utf-8"
    )
    console.print(f"[green]{len(findings)} finding(s)[/green] -> {out_path}")


@app.command()
def graph(
    input: str = typer.Option(..., "--input", help="Path to a DomainSnapshot JSON file."),
    output: str = typer.Option("./reports/attack_graph.html", "--output", help="Interactive HTML graph output path."),
    export_json_path: str | None = typer.Option(None, "--export-json", help="Also export graph data as JSON."),
    export_graphml_path: str | None = typer.Option(None, "--export-graphml", help="Also export graph as GraphML."),
) -> None:
    """Build the attack relationship graph and export it for inspection."""
    settings = load_settings()
    configure_logging(settings.logging.level, settings.logging.log_file)

    snapshot = _load_snapshot(input)
    g = build_graph(snapshot)

    cycles = detect_cycles(g)
    privileged = privileged_destination_nodes(g)
    console.print(f"Graph: {g.number_of_nodes()} nodes, {g.number_of_edges()} edges")
    console.print(f"Privileged destination nodes: {len(privileged)}")
    if cycles:
        console.print(f"[yellow]{len(cycles)} circular relationship(s) detected.[/yellow]")

    try:
        html_path = export_interactive_html(g, output, highlight_nodes=privileged)
        console.print(f"[green]Interactive graph[/green] -> {html_path}")
    except ADPathFinderError as exc:
        err_console.print(f"[bold red]{exc}[/bold red]")

    if export_json_path:
        export_json(g, export_json_path)
        console.print(f"Graph JSON -> {export_json_path}")
    if export_graphml_path:
        export_graphml(g, export_graphml_path)
        console.print(f"Graph GraphML -> {export_graphml_path}")


@app.command()
def paths(
    input: str = typer.Option(..., "--input", help="Path to a DomainSnapshot JSON file."),
    source: str = typer.Option(..., "--source", help="Source identity, e.g. sAMAccountName or DN."),
    target: str = typer.Option(..., "--target", help="Target object name (e.g. 'Domain Admins') or DN."),
    all_alternatives: bool = typer.Option(False, "--all", help="Show multiple alternative paths, not just the shortest."),
    max_paths: int | None = typer.Option(None, "--max-paths", help="Cap the number of alternative paths shown."),
) -> None:
    """Find and rank attack paths from a source identity to a target asset."""
    settings = load_settings()
    configure_logging(settings.logging.level, settings.logging.log_file)

    snapshot = _load_snapshot(input)
    g = build_graph(snapshot)

    source_node = _resolve_node(g, source)
    target_node = _resolve_node(g, target)
    if source_node is None:
        err_console.print(f"[bold red]Source not found in graph:[/bold red] {source}")
        raise typer.Exit(code=1)
    if target_node is None:
        err_console.print(f"[bold red]Target not found in graph:[/bold red] {target}")
        raise typer.Exit(code=1)

    try:
        if all_alternatives:
            found = all_paths(
                g, source_node, target_node,
                max_length=settings.analysis.max_path_length,
                max_paths=max_paths or settings.analysis.max_paths_per_target,
            )
        else:
            single = shortest_path(g, source_node, target_node)
            found = [single] if single else []
    except ADPathFinderError as exc:
        err_console.print(f"[bold red]{exc}[/bold red]")
        raise typer.Exit(code=1)

    if not found:
        console.print(f"[yellow]No path found from '{source}' to '{target}'.[/yellow]")
        raise typer.Exit(code=0)

    for path in found:
        chain = " -> ".join([path.hops[0].source_name] + [h.target_name for h in path.hops])
        console.print(f"[bold]{path.severity.value} ({path.risk_score}/100)[/bold]  {chain}")
        console.print(f"  {path.explanation}")

    choke_points = single_points_of_escalation(g, privileged_destination_nodes(g))
    if choke_points:
        console.print(f"\n[cyan]Single points of escalation in the graph:[/cyan] {', '.join(choke_points[:10])}")


def _resolve_node(g, identifier: str) -> str | None:
    if identifier in g:
        return identifier
    for node, data in g.nodes(data=True):
        if data.get("label", "").lower() == identifier.lower():
            return node
    return None


@app.command()
def report(
    input: str = typer.Option(..., "--input", help="Path to a DomainSnapshot JSON file."),
    format: str = typer.Option("html", "--format", help="Report format: html, json, or markdown."),
    output: str | None = typer.Option(None, "--output", help="Output path (default derived from format)."),
    source: str | None = typer.Option(None, "--source", help="Optional: include reachability paths from this source."),
) -> None:
    """Generate a full security assessment report (findings + attack paths)."""
    settings = load_settings()
    configure_logging(settings.logging.level, settings.logging.log_file)
    rules = load_detection_rules()

    snapshot = _load_snapshot(input)
    findings = run_all_detectors(snapshot, rules)

    g = build_graph(snapshot)
    privileged = privileged_destination_nodes(g)
    attack_paths = []
    if source:
        source_node = _resolve_node(g, source)
        if source_node:
            attack_paths = reachable_privileged_targets(g, source_node, privileged)
        else:
            err_console.print(f"[yellow]Source '{source}' not found — report will omit attack paths.[/yellow]")

    default_output = {"html": "./reports/assessment.html", "json": "./reports/assessment.json", "markdown": "./reports/assessment.md"}
    out_path = output or default_output.get(format, "./reports/assessment.html")

    try:
        if format == "html":
            path_written = generate_html_report(
                snapshot, findings, attack_paths, out_path,
                company_name=settings.reporting.company_name,
                assessor_name=settings.reporting.assessor_name,
            )
        elif format == "json":
            path_written = generate_json_report(snapshot, findings, attack_paths, out_path)
        elif format == "markdown":
            path_written = generate_markdown_report(snapshot, findings, attack_paths, out_path)
        else:
            err_console.print(f"[bold red]Unknown format:[/bold red] {format}")
            raise typer.Exit(code=1)
    except ADPathFinderError as exc:
        err_console.print(f"[bold red]Report generation failed:[/bold red] {exc}")
        raise typer.Exit(code=1)

    console.print(f"[green]Report written[/green] -> {path_written}")


@app.command()
def validate(
    input: str = typer.Option(..., "--input", help="Path to a DomainSnapshot JSON file to validate."),
) -> None:
    """Validate that a snapshot JSON file parses and report basic stats —
    useful for checking a hand-crafted synthetic dataset before use."""
    snapshot = _load_snapshot(input)
    table = Table(title="Snapshot validation")
    table.add_column("Metric")
    table.add_column("Value")
    table.add_row("Domain", snapshot.domain.name)
    table.add_row("Users", str(len(snapshot.users)))
    table.add_row("Groups", str(len(snapshot.groups)))
    table.add_row("Computers", str(len(snapshot.computers)))
    table.add_row("OUs", str(len(snapshot.ous)))
    table.add_row("Collection notes", str(len(snapshot.collection_notes)))
    console.print(table)
    console.print("[green]Snapshot is valid.[/green]")


if __name__ == "__main__":
    app()
