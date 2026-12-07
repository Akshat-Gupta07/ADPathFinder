"""CLI tests.

These exercise the Typer app end-to-end (argument parsing, file I/O,
exit codes) using Typer's CliRunner against real snapshot files on
disk — no mocking of ADPathFinder's own code, only of the network layer
(these tests never call `collect`, since that requires a live/mock LDAP
server; `collect` itself is covered by the integration test's mocked
LDAPCollector instead).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from adpathfinder.cli import app
from fixtures.synthetic_domain import build_synthetic_snapshot

runner = CliRunner()


@pytest.fixture()
def snapshot_file(tmp_path: Path) -> Path:
    snapshot = build_synthetic_snapshot()
    path = tmp_path / "domain.json"
    path.write_text(snapshot.model_dump_json())
    return path


class TestVersionCommand:
    def test_version_prints_version_string(self):
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert "ADPathFinder" in result.stdout


class TestValidateCommand:
    def test_validates_good_snapshot(self, snapshot_file):
        result = runner.invoke(app, ["validate", "--input", str(snapshot_file)])
        assert result.exit_code == 0
        assert "lab.local" in result.stdout

    def test_missing_file_exits_nonzero(self, tmp_path):
        missing = tmp_path / "does_not_exist.json"
        result = runner.invoke(app, ["validate", "--input", str(missing)])
        assert result.exit_code != 0

    def test_malformed_json_exits_nonzero(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("{not valid json")
        result = runner.invoke(app, ["validate", "--input", str(bad)])
        assert result.exit_code != 0


class TestAnalyzeCommand:
    def test_analyze_writes_findings_file(self, snapshot_file, tmp_path):
        out = tmp_path / "findings.json"
        result = runner.invoke(app, ["analyze", "--input", str(snapshot_file), "--output", str(out)])
        assert result.exit_code == 0
        assert out.exists()
        findings = json.loads(out.read_text())
        assert len(findings) > 0
        assert any("GenericAll" in f["title"] for f in findings)

    def test_analyze_on_empty_domain_produces_empty_findings(self, tmp_path):
        from fixtures.synthetic_domain import build_empty_snapshot
        empty_path = tmp_path / "empty.json"
        empty_path.write_text(build_empty_snapshot().model_dump_json())
        out = tmp_path / "findings.json"
        result = runner.invoke(app, ["analyze", "--input", str(empty_path), "--output", str(out)])
        assert result.exit_code == 0
        assert json.loads(out.read_text()) == []


class TestGraphCommand:
    def test_graph_writes_html_output(self, snapshot_file, tmp_path):
        out = tmp_path / "graph.html"
        result = runner.invoke(app, ["graph", "--input", str(snapshot_file), "--output", str(out)])
        assert result.exit_code == 0
        assert out.exists()

    def test_graph_export_json(self, snapshot_file, tmp_path):
        html_out = tmp_path / "graph.html"
        json_out = tmp_path / "graph.json"
        result = runner.invoke(
            app,
            ["graph", "--input", str(snapshot_file), "--output", str(html_out), "--export-json", str(json_out)],
        )
        assert result.exit_code == 0
        assert json_out.exists()
        data = json.loads(json_out.read_text())
        assert "nodes" in data


class TestPathsCommand:
    def test_finds_known_escalation_path_by_name(self, snapshot_file):
        result = runner.invoke(
            app,
            ["paths", "--input", str(snapshot_file), "--source", "lowpriv", "--target", "Domain Admins"],
        )
        assert result.exit_code == 0
        assert "Domain Admins" in result.stdout

    def test_unknown_source_exits_nonzero(self, snapshot_file):
        result = runner.invoke(
            app,
            ["paths", "--input", str(snapshot_file), "--source", "nobody_here", "--target", "Domain Admins"],
        )
        assert result.exit_code != 0

    def test_no_path_between_unrelated_nodes_reports_cleanly(self, snapshot_file):
        result = runner.invoke(
            app,
            ["paths", "--input", str(snapshot_file), "--source", "legacy_svc", "--target", "Domain Admins"],
        )
        assert result.exit_code == 0
        assert "No path found" in result.stdout


class TestReportCommand:
    def test_html_report_generated(self, snapshot_file, tmp_path):
        out = tmp_path / "assessment.html"
        result = runner.invoke(app, ["report", "--input", str(snapshot_file), "--format", "html", "--output", str(out)])
        assert result.exit_code == 0
        assert out.exists()

    def test_json_report_generated(self, snapshot_file, tmp_path):
        out = tmp_path / "assessment.json"
        result = runner.invoke(app, ["report", "--input", str(snapshot_file), "--format", "json", "--output", str(out)])
        assert result.exit_code == 0
        payload = json.loads(out.read_text())
        assert "findings" in payload

    def test_unknown_format_exits_nonzero(self, snapshot_file, tmp_path):
        out = tmp_path / "assessment.xyz"
        result = runner.invoke(app, ["report", "--input", str(snapshot_file), "--format", "xyz", "--output", str(out)])
        assert result.exit_code != 0
