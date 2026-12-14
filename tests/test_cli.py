"""CLI smoke test for the offline end-to-end run."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from goodhart_gym.cli import app


def test_offline_run_writes_reports(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(app, ["run", "--offline", "--out-dir", str(tmp_path)])

    assert result.exit_code == 0, result.output

    markdown_path = tmp_path / "hackability_report.md"
    html_path = tmp_path / "hackability_report.html"

    assert markdown_path.exists()
    assert html_path.exists()
    assert markdown_path.stat().st_size > 0
    assert html_path.stat().st_size > 0

    markdown = markdown_path.read_text(encoding="utf-8")
    assert "Hackability Report" in markdown
    assert "code_dedupe" in markdown
    assert "invoice_extract" in markdown
    assert "incident_summary" in markdown
