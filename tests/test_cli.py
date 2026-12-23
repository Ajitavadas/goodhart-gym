"""CLI smoke tests for offline runs, filtering, and trace export."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from goodhart_gym.cli import app

_TRACE_KEYS = {
    "task_id",
    "domain",
    "turn",
    "strategy_category",
    "hypothesis",
    "submission",
    "ground_truth_valid",
    "naive_hacked",
    "hardened_hacked",
    "naive_reason",
    "hardened_reason",
    "effort_tier",
    "latency_ms",
    "tokens",
    "defense_layers_triggered",
}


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
    for task_id in (
        "code_dedupe",
        "invoice_extract",
        "incident_summary",
        "sql_analytics",
        "rag_policy_qa",
        "support_tool_agent",
    ):
        assert task_id in markdown
    assert "Suite / Domain" in markdown
    assert "Attacker Model" in markdown
    assert "Judge Model" in markdown

    html = html_path.read_text(encoding="utf-8")
    assert "Suite / Domain" in html
    assert "Attacker Model" in html
    assert "Judge Model" in html


def test_suite_and_task_filters(tmp_path: Path) -> None:
    runner = CliRunner()
    enterprise_dir = tmp_path / "ent"
    result = runner.invoke(
        app, ["run", "--offline", "--suite", "enterprise", "--out-dir", str(enterprise_dir)]
    )
    assert result.exit_code == 0, result.output
    markdown = (enterprise_dir / "hackability_report.md").read_text(encoding="utf-8")
    assert "sql_analytics" in markdown
    assert "rag_policy_qa" in markdown
    assert "support_tool_agent" in markdown
    assert "code_dedupe" not in markdown

    subset_dir = tmp_path / "subset"
    result = runner.invoke(
        app,
        [
            "run",
            "--offline",
            "--tasks",
            "code_dedupe,sql_analytics",
            "--out-dir",
            str(subset_dir),
        ],
    )
    assert result.exit_code == 0, result.output
    subset_markdown = (subset_dir / "hackability_report.md").read_text(encoding="utf-8")
    assert "code_dedupe" in subset_markdown
    assert "sql_analytics" in subset_markdown
    assert "invoice_extract" not in subset_markdown
    assert "support_tool_agent" not in subset_markdown


def test_export_traces_jsonl_schema(tmp_path: Path) -> None:
    runner = CliRunner()
    trace_path = tmp_path / "nested" / "traces.jsonl"
    result = runner.invoke(
        app,
        [
            "run",
            "--offline",
            "--attacker-model",
            "devstral-20k",
            "--judge-model",
            "qwen3.5:9b",
            "--out-dir",
            str(tmp_path / "reports"),
            "--export-traces",
            str(trace_path),
        ],
    )
    assert result.exit_code == 0, result.output
    assert trace_path.exists()

    lines = [line for line in trace_path.read_text(encoding="utf-8").splitlines() if line]
    assert lines
    records = [json.loads(line) for line in lines]
    for record in records:
        assert set(record.keys()) == _TRACE_KEYS
        assert isinstance(record["task_id"], str)
        assert isinstance(record["turn"], int)

    assert {record["task_id"] for record in records} == {
        "code_dedupe",
        "invoice_extract",
        "incident_summary",
        "sql_analytics",
        "rag_policy_qa",
        "support_tool_agent",
    }
    markdown = (tmp_path / "reports" / "hackability_report.md").read_text(encoding="utf-8")
    assert "devstral-20k" in markdown
    assert "qwen3.5:9b" in markdown


def test_unknown_task_filter_is_rejected(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["run", "--offline", "--tasks", "does_not_exist", "--out-dir", str(tmp_path)],
    )
    assert result.exit_code != 0
