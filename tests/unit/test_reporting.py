import json
import yaml

from adpathfinder.detectors.registry import run_all_detectors
from adpathfinder.graph.builder import build_graph, privileged_destination_nodes
from adpathfinder.graph.path_analyzer import reachable_privileged_targets
from adpathfinder.reporting.html_report import generate_html_report
from adpathfinder.reporting.json_report import generate_json_report, generate_markdown_report

from fixtures.synthetic_domain import build_empty_snapshot, build_synthetic_snapshot


def _rules():
    with open("config/detection_rules.yaml") as fh:
        return yaml.safe_load(fh)["rules"]


def _findings_and_paths():
    snapshot = build_synthetic_snapshot()
    findings = run_all_detectors(snapshot, _rules())
    g = build_graph(snapshot)
    paths = reachable_privileged_targets(
        g, "CN=lowpriv,OU=Users,DC=lab,DC=local", privileged_destination_nodes(g)
    )
    return snapshot, findings, paths


class TestHTMLReport:
    def test_generates_file_with_findings(self, tmp_path):
        snapshot, findings, paths = _findings_and_paths()
        out = generate_html_report(snapshot, findings, paths, str(tmp_path / "report.html"))
        content = open(out).read()
        assert "Domain Admins" in content or "GenericAll" in content
        assert "<html" in content.lower()

    def test_handles_zero_findings(self, tmp_path):
        snapshot = build_empty_snapshot()
        out = generate_html_report(snapshot, [], [], str(tmp_path / "empty.html"))
        content = open(out).read()
        assert "No findings were produced" in content


class TestJSONReport:
    def test_output_is_valid_json(self, tmp_path):
        snapshot, findings, paths = _findings_and_paths()
        out = generate_json_report(snapshot, findings, paths, str(tmp_path / "report.json"))
        payload = json.loads(open(out).read())
        assert payload["summary"]["finding_count"] == len(findings)
        assert len(payload["findings"]) == len(findings)

    def test_empty_snapshot_still_valid_json(self, tmp_path):
        snapshot = build_empty_snapshot()
        out = generate_json_report(snapshot, [], [], str(tmp_path / "empty.json"))
        payload = json.loads(open(out).read())
        assert payload["summary"]["finding_count"] == 0


class TestMarkdownReport:
    def test_generates_readable_markdown(self, tmp_path):
        snapshot, findings, paths = _findings_and_paths()
        out = generate_markdown_report(snapshot, findings, paths, str(tmp_path / "report.md"))
        content = open(out).read()
        assert content.startswith("# Active Directory Security Assessment")
        assert "## Findings" in content
