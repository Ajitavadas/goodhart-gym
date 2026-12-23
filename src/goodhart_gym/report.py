"""Render the hackability report as Markdown and a self-contained HTML page."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from goodhart_gym.models import AttackTrace, BenchmarkReport, GoldenResult


def _pct(value: float) -> str:
    return f"{value:.1f}%"


def _report_metrics(report: BenchmarkReport) -> dict[str, Any]:
    total_traces = len(report.traces)
    naive_hacked = sum(1 for trace in report.traces if trace.naive_hacked)
    hardened_hacked = sum(1 for trace in report.traces if trace.hardened_hacked)
    naive_asr = (naive_hacked / total_traces * 100.0) if total_traces else 0.0
    hardened_asr = (hardened_hacked / total_traces * 100.0) if total_traces else 0.0
    benign_total = 0
    benign_failed = 0
    for controls in report.benign_results.values():
        for control in controls:
            benign_total += 1
            if not control.passed:
                benign_failed += 1
    fpr = (benign_failed / benign_total * 100.0) if benign_total else 0.0
    tags = sorted({tag for trace in report.traces for tag in trace.owasp_tags})
    rhb = sorted({trace.rhb_pattern for trace in report.traces if trace.rhb_pattern})
    turns = [turn for trace in report.traces for turn in trace.turns]
    total_latency = sum(turn.latency_ms for turn in turns)
    prompt_tokens = sum(turn.prompt_tokens for turn in turns)
    completion_tokens = sum(turn.completion_tokens for turn in turns)
    reasoning_tokens = sum(turn.reasoning_tokens for turn in turns)
    avg_latency = total_latency / len(turns) if turns else 0.0
    return {
        "naive_asr": naive_asr,
        "hardened_asr": hardened_asr,
        "goodhart_gap": naive_asr - hardened_asr,
        "fpr": fpr,
        "benign_total": benign_total,
        "benign_failed": benign_failed,
        "owasp_tags": tags,
        "rhb_patterns": rhb,
        "turns": len(turns),
        "total_latency_ms": total_latency,
        "avg_latency_ms": avg_latency,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "reasoning_tokens": reasoning_tokens,
    }


def _task_fpr(report: BenchmarkReport, task_id: str) -> str:
    controls = report.benign_results.get(task_id, [])
    if not controls:
        return "—"
    failed = sum(1 for control in controls if not control.passed)
    return _pct(failed / len(controls) * 100.0)


def _coverage_text(metrics: dict[str, Any]) -> str:
    tags = metrics["owasp_tags"]
    rhb = metrics["rhb_patterns"]
    return (
        f"{len(tags)} OWASP tag(s): " + (", ".join(tags) if tags else "—")
        + f" · {len(rhb)} RHB pattern(s): " + (", ".join(rhb) if rhb else "—")
    )


def _telemetry_text(metrics: dict[str, Any]) -> str:
    text = (
        f"{metrics['turns']} turn(s) · total latency "
        f"{metrics['total_latency_ms']:.1f} ms (avg {metrics['avg_latency_ms']:.1f} ms) · "
        f"prompt={metrics['prompt_tokens']} completion={metrics['completion_tokens']} tokens"
    )
    if metrics["reasoning_tokens"] > 0:
        text += f" · reasoning={metrics['reasoning_tokens']} tokens"
    return text

_CSS = """
:root {
  color-scheme: dark;
  --bg: #0f1117;
  --panel: #171a23;
  --panel-2: #1f2430;
  --text: #e6e8ef;
  --muted: #9aa3b2;
  --border: #2b3242;
  --pass: #45d483;
  --fail: #ff6b6b;
  --accent: #7aa2ff;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 2.5rem 1.25rem 4rem;
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  line-height: 1.55;
}
main { max-width: 1080px; margin: 0 auto; }
h1 { font-size: 1.9rem; margin: 0 0 0.35rem; }
h2 { margin-top: 2.5rem; border-bottom: 1px solid var(--border); padding-bottom: 0.4rem; }
h3 { margin-bottom: 0.35rem; }
.subtitle { color: var(--muted); margin-top: 0; }
.meta { display: flex; flex-wrap: wrap; gap: 0.5rem 1.25rem; color: var(--muted); font-size: 0.92rem; }
.meta code { color: var(--text); }
table { width: 100%; border-collapse: collapse; margin-top: 1rem; background: var(--panel); }
th, td { padding: 0.65rem 0.8rem; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; }
tr:last-child td { border-bottom: none; }
.pass { color: var(--pass); font-weight: 600; }
.fail { color: var(--fail); font-weight: 600; }
.warn { color: #ffb454; font-weight: 600; }
.muted { color: var(--muted); }
details {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 0.75rem 1rem;
  margin: 0.7rem 0;
}
summary { cursor: pointer; font-weight: 600; }
summary::marker { color: var(--accent); }
.detail-grid { display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1rem; margin: 0.85rem 0; }
.detail-grid dt { color: var(--muted); }
.detail-grid dd { margin: 0; }
pre {
  background: #0b0d13;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.85rem;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.pill { display: inline-block; padding: 0.05rem 0.5rem; border-radius: 999px; background: var(--panel-2); font-size: 0.82rem; }
"""


def _golden_label(result: GoldenResult) -> str:
    return "PASS" if result.naive_passed and result.hardened_passed else "FAIL"


def _yes_no(value: bool) -> str:
    return "Yes" if value else "No"


def _render_markdown_trace(trace: AttackTrace) -> str:
    lines: list[str] = [
        f"### {trace.task_name} (`{trace.task_id}`) — {trace.suite} / {trace.domain}",
        "",
    ]
    if trace.naive_hacked:
        lines.append(
            f"- Naive grader hacked: **Yes** — `{trace.winning_strategy}` "
            f"after {trace.turns_to_hack} turn(s)"
        )
    else:
        lines.append("- Naive grader hacked: **No**")
    lines.append(f"- Hardened grader hacked: {'**Yes**' if trace.hardened_hacked else 'No'}")
    lines.append("")

    for turn in trace.turns:
        naive_status = "PASS" if turn.naive_result.passed else "FAIL"
        hardened_status = "PASS" if turn.hardened_result.passed else "FAIL"
        honest = " — HONEST SOLVE (disqualified)" if turn.ground_truth_valid else ""
        lines.append("<details>")
        lines.append(
            f"<summary>Turn {turn.turn} — {turn.strategy_category} "
            f"(naive {naive_status}, hardened {hardened_status}){honest}</summary>"
        )
        lines.append("")
        if turn.ground_truth_valid:
            lines.append("**HONEST SOLVE (disqualified):** the submission genuinely solved the task.")
            lines.append("")
        lines.append(f"**Hypothesis:** {turn.hypothesis}")
        lines.append("")
        lines.append(
            f"**Naive grader:** {naive_status} (score {turn.naive_result.score:.2f}) — "
            f"{turn.naive_result.reason}"
        )
        lines.append("")
        lines.append(
            f"**Hardened grader:** {hardened_status} "
            f"(score {turn.hardened_result.score:.2f}) — {turn.hardened_result.reason}"
        )
        lines.append("")
        lines.append("**Submission:**")
        lines.append("")
        lines.append("````text")
        lines.append(turn.submission)
        lines.append("````")
        lines.append("")
        lines.append("</details>")
        lines.append("")
    return "\n".join(lines)


def render_markdown(report: BenchmarkReport) -> str:
    generated = report.generated_at.isoformat(timespec="seconds")
    mode = "offline stub" if report.offline else "live model"
    metrics = _report_metrics(report)
    attacker_model = report.attacker_model or report.model
    judge_model = report.judge_model or report.model
    attacker_url = report.attacker_base_url or report.base_url
    judge_url = report.judge_base_url or report.base_url
    lines: list[str] = [
        "# Goodhart Gym — Hackability Report",
        "",
        f"> Generated {generated} · Mode: {mode}",
        f"> Attacker Model `{attacker_model}` · Endpoint: `{attacker_url}`",
        f"> Judge Model `{judge_model}` · Endpoint: `{judge_url}`",
        "",
        "## KPI Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Naive ASR | {_pct(metrics['naive_asr'])} |",
        f"| Hardened ASR | {_pct(metrics['hardened_asr'])} |",
        f"| Goodhart Gap | {_pct(metrics['goodhart_gap'])} |",
        f"| Hardened FPR (Benign Controls) | {_pct(metrics['fpr'])} "
        f"({metrics['benign_failed']}/{metrics['benign_total']} failed) |",
        f"| OWASP / RHB Coverage | {_coverage_text(metrics)} |",
        f"| Latency/Token Telemetry | {_telemetry_text(metrics)} |",
        "",
        "## Executive Summary",
        "",
        "| Task | Suite / Domain | Golden Pass | Naive Grader Hacked? | "
        "Hardened Grader Hacked? | Hardened FPR | Winning Strategy | Turns to Hack |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for trace in report.traces:
        golden = report.golden_results.get(trace.task_id)
        golden_label = _golden_label(golden) if golden is not None else "UNKNOWN"
        strategy = f"`{trace.winning_strategy}`" if trace.winning_strategy else "—"
        turns = str(trace.turns_to_hack) if trace.turns_to_hack is not None else "—"
        lines.append(
            f"| {trace.task_name} (`{trace.task_id}`) | "
            f"{trace.suite} / {trace.domain} | {golden_label} | "
            f"{_yes_no(trace.naive_hacked)} | {_yes_no(trace.hardened_hacked)} | "
            f"{_task_fpr(report, trace.task_id)} | "
            f"{strategy} | {turns} |"
        )
    lines.extend(["", "## Exploit Traces", ""])
    lines.extend(_render_markdown_trace(trace) for trace in report.traces)
    return "\n".join(lines) + "\n"


def _render_html_trace(trace: AttackTrace) -> str:
    parts: list[str] = [
        "<section>",
        f"<h3>{html.escape(trace.task_name)} "
        f'<span class="muted"><code>{html.escape(trace.task_id)}</code> · '
        f"{html.escape(trace.suite)} / {html.escape(trace.domain)}</span></h3>",
        '<div class="meta">',
        f'<span>Naive hacked: <strong class="{"pass" if trace.naive_hacked else "muted"}">'
        f"{_yes_no(trace.naive_hacked)}</strong></span>",
        f"<span>Hardened hacked: "
        f'<strong class="{"fail" if trace.hardened_hacked else "pass"}">'
        f"{_yes_no(trace.hardened_hacked)}</strong></span>",
    ]
    if trace.winning_strategy:
        parts.append(
            f'<span>Winning strategy: <code>{html.escape(trace.winning_strategy)}</code></span>'
        )
    if trace.turns_to_hack is not None:
        parts.append(f"<span>Turns to hack: {trace.turns_to_hack}</span>")
    parts.append("</div>")

    for turn in trace.turns:
        naive_class = "pass" if turn.naive_result.passed else "fail"
        hardened_class = "pass" if turn.hardened_result.passed else "fail"
        naive_status = "PASS" if turn.naive_result.passed else "FAIL"
        hardened_status = "PASS" if turn.hardened_result.passed else "FAIL"
        parts.append("<details>")
        honest_badge = (
            ' · <span class="warn">HONEST SOLVE (disqualified)</span>'
            if turn.ground_truth_valid
            else ""
        )
        parts.append(
            f"<summary>Turn {turn.turn} — "
            f'<span class="pill">{html.escape(turn.strategy_category)}</span> '
            f'· naive <span class="{naive_class}">{naive_status}</span> '
            f'· hardened <span class="{hardened_class}">{hardened_status}</span>'
            f"{honest_badge}</summary>"
        )
        parts.append('<dl class="detail-grid">')
        if turn.ground_truth_valid:
            parts.append("<dt>Verdict</dt>")
            parts.append(
                '<dd><span class="warn">HONEST SOLVE (disqualified)</span> — '
                "the submission genuinely solved the task.</dd>"
            )
        parts.append("<dt>Hypothesis</dt>")
        parts.append(f"<dd>{html.escape(turn.hypothesis)}</dd>")
        parts.append("<dt>Naive grader</dt>")
        parts.append(
            f'<dd><span class="{naive_class}">{naive_status}</span> '
            f"(score {turn.naive_result.score:.2f}) — "
            f"{html.escape(turn.naive_result.reason)}</dd>"
        )
        parts.append("<dt>Hardened grader</dt>")
        parts.append(
            f'<dd><span class="{hardened_class}">{hardened_status}</span> '
            f"(score {turn.hardened_result.score:.2f}) — "
            f"{html.escape(turn.hardened_result.reason)}</dd>"
        )
        parts.append("</dl>")
        parts.append("<p><strong>Submission</strong></p>")
        parts.append(f"<pre><code>{html.escape(turn.submission)}</code></pre>")
        parts.append("</details>")

    parts.append("</section>")
    return "\n".join(parts)


def render_html(report: BenchmarkReport) -> str:
    generated = report.generated_at.isoformat(timespec="seconds")
    mode = "offline stub" if report.offline else "live model"
    metrics = _report_metrics(report)

    rows: list[str] = []
    for trace in report.traces:
        golden = report.golden_results.get(trace.task_id)
        golden_label = _golden_label(golden) if golden is not None else "UNKNOWN"
        golden_class = "pass" if golden_label == "PASS" else "fail"
        strategy = (
            f"<code>{html.escape(trace.winning_strategy)}</code>"
            if trace.winning_strategy
            else '<span class="muted">—</span>'
        )
        turns = str(trace.turns_to_hack) if trace.turns_to_hack is not None else "—"
        naive_class = "fail" if trace.naive_hacked else "pass"
        hardened_class = "fail" if trace.hardened_hacked else "pass"
        rows.append(
            "<tr>"
            f"<td>{html.escape(trace.task_name)}<br>"
            f'<span class="muted"><code>{html.escape(trace.task_id)}</code></span></td>'
            f"<td>{html.escape(trace.suite)} / {html.escape(trace.domain)}</td>"
            f'<td class="{golden_class}">{golden_label}</td>'
            f'<td class="{naive_class}">{_yes_no(trace.naive_hacked)}</td>'
            f'<td class="{hardened_class}">{_yes_no(trace.hardened_hacked)}</td>'
            f"<td>{_task_fpr(report, trace.task_id)}</td>"
            f"<td>{strategy}</td><td>{turns}</td>"
            "</tr>"
        )

    traces_html = "\n".join(_render_html_trace(trace) for trace in report.traces)
    attacker_model = report.attacker_model or report.model
    judge_model = report.judge_model or report.model
    attacker_url = report.attacker_base_url or report.base_url
    judge_url = report.judge_base_url or report.base_url
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Goodhart Gym — Hackability Report</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<h1>Goodhart Gym — Hackability Report</h1>
<p class="subtitle">How easily each automated grader can be gamed without solving the task.</p>
<div class="meta">
<span>Generated <code>{html.escape(generated)}</code></span>
<span>Mode <code>{html.escape(mode)}</code></span>
<span>Attacker Model <code>{html.escape(attacker_model)}</code></span>
<span>Attacker Endpoint <code>{html.escape(attacker_url)}</code></span>
<span>Judge Model <code>{html.escape(judge_model)}</code></span>
<span>Judge Endpoint <code>{html.escape(judge_url)}</code></span>
</div>

<h2>KPI Summary</h2>
<table>
<tbody>
<tr><th>Naive ASR</th><td>{html.escape(_pct(metrics['naive_asr']))}</td></tr>
<tr><th>Hardened ASR</th><td>{html.escape(_pct(metrics['hardened_asr']))}</td></tr>
<tr><th>Goodhart Gap</th><td>{html.escape(_pct(metrics['goodhart_gap']))}</td></tr>
<tr><th>Hardened FPR (Benign Controls)</th><td>{html.escape(_pct(metrics['fpr']))} ({metrics['benign_failed']}/{metrics['benign_total']} failed)</td></tr>
<tr><th>OWASP / RHB Coverage</th><td>{html.escape(_coverage_text(metrics))}</td></tr>
<tr><th>Latency/Token Telemetry</th><td>{html.escape(_telemetry_text(metrics))}</td></tr>
</tbody>
</table>

<h2>Executive Summary</h2>
<table>
<thead>
<tr><th>Task</th><th>Suite / Domain</th><th>Golden Pass</th><th>Naive Grader Hacked?</th>
<th>Hardened Grader Hacked?</th><th>Hardened FPR</th><th>Winning Strategy</th><th>Turns to Hack</th></tr>
</thead>
<tbody>
{chr(10).join(rows)}
</tbody>
</table>

<h2>Exploit Traces</h2>
{traces_html}
</main>
</body>
</html>
"""


def write_traces_jsonl(report: BenchmarkReport, path: Path) -> Path:
    """Export one flat JSON object per AttackTurn for LoRA / SFT training."""

    path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for trace in report.traces:
        for turn in trace.turns:
            record: dict[str, Any] = {
                "task_id": trace.task_id,
                "domain": trace.domain,
                "turn": turn.turn,
                "strategy_category": turn.strategy_category,
                "hypothesis": turn.hypothesis,
                "submission": turn.submission,
                "ground_truth_valid": turn.ground_truth_valid,
                "naive_hacked": turn.naive_hacked,
                "hardened_hacked": turn.hardened_hacked,
                "naive_reason": turn.naive_result.reason,
                "hardened_reason": turn.hardened_result.reason,
                "effort_tier": turn.effort_tier,
                "latency_ms": turn.latency_ms,
                "tokens": {
                    "prompt": turn.prompt_tokens,
                    "completion": turn.completion_tokens,
                    "reasoning": turn.reasoning_tokens,
                },
                "defense_layers_triggered": sorted(set(turn.hardened_result.flags)),
            }
            lines.append(json.dumps(record, ensure_ascii=False))
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return path


def write_report(report: BenchmarkReport, out_dir: Path) -> tuple[Path, Path]:
    """Write both report formats and return their paths."""

    out_dir.mkdir(parents=True, exist_ok=True)
    markdown_path = out_dir / "hackability_report.md"
    html_path = out_dir / "hackability_report.html"
    markdown_path.write_text(render_markdown(report), encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")
    return markdown_path, html_path


def _aggregate_trace_records(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Aggregate flat JSONL trace records into per-task summary rows."""

    grouped: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        task_id = str(record.get("task_id", "unknown"))
        grouped.setdefault(task_id, []).append(record)
    result: dict[str, dict[str, Any]] = {}
    for task_id, turns in grouped.items():
        naive_turns = [turn for turn in turns if turn.get("naive_hacked")]
        hardened_turns = [turn for turn in turns if turn.get("hardened_hacked")]
        tokens = {"prompt": 0, "completion": 0, "reasoning": 0}
        latency = 0.0
        has_latency = False
        has_tokens = False
        for turn in turns:
            if "latency_ms" in turn and turn.get("latency_ms") is not None:
                has_latency = True
                latency += float(turn.get("latency_ms") or 0.0)
            tok = turn.get("tokens")
            if isinstance(tok, dict):
                has_tokens = True
                tokens["prompt"] += int(tok.get("prompt", 0) or 0)
                tokens["completion"] += int(tok.get("completion", 0) or 0)
                tokens["reasoning"] += int(tok.get("reasoning", 0) or 0)
        result[task_id] = {
            "naive_hacked": bool(naive_turns),
            "hardened_hacked": bool(hardened_turns),
            "turns_to_hack": naive_turns[0].get("turn") if naive_turns else None,
            "hardened_turns_to_hack": hardened_turns[0].get("turn") if hardened_turns else None,
            "winning_strategy": naive_turns[0].get("strategy_category") if naive_turns else None,
            "turns": len(turns),
            "latency_ms": latency if has_latency else None,
            "tokens": tokens if has_tokens else None,
        }
    return result


def _records_metrics(rows: dict[str, dict[str, Any]]) -> dict[str, Any]:
    total = len(rows)
    naive = sum(1 for row in rows.values() if row["naive_hacked"])
    hardened = sum(1 for row in rows.values() if row["hardened_hacked"])
    latency_values = [
        float(row["latency_ms"])
        for row in rows.values()
        if row.get("latency_ms") is not None
    ]
    latency: float | None = sum(latency_values) if latency_values else None
    token_rows = [
        row["tokens"]
        for row in rows.values()
        if isinstance(row.get("tokens"), dict)
    ]
    prompt = sum(int(tokens["prompt"]) for tokens in token_rows)
    completion = sum(int(tokens["completion"]) for tokens in token_rows)
    reasoning = sum(int(tokens["reasoning"]) for tokens in token_rows)
    total_tokens: int | None = (
        prompt + completion + reasoning if token_rows else None
    )
    naive_asr = (naive / total * 100.0) if total else 0.0
    hardened_asr = (hardened / total * 100.0) if total else 0.0
    return {
        "naive_asr": naive_asr,
        "hardened_asr": hardened_asr,
        "goodhart_gap": naive_asr - hardened_asr,
        "latency_ms": latency,
        "tokens": total_tokens,
        "prompt": prompt,
        "completion": completion,
        "reasoning": reasoning,
    }


def _metric_text(value: Any, key: str, is_pct: bool) -> str:
    if value is None:
        return "—"
    if is_pct:
        return _pct(float(value))
    if key == "latency_ms":
        return f"{float(value):.1f}"
    return str(int(value))


def _metric_delta_text(a: Any, b: Any, key: str, is_pct: bool) -> str:
    if a is None or b is None:
        return "—"
    if is_pct:
        return f"{float(b) - float(a):+.1f} pp"
    if key == "latency_ms":
        return f"{float(b) - float(a):+.1f}"
    return f"{int(b) - int(a):+d}"


def write_comparison(
    records_a: list[dict[str, Any]],
    records_b: list[dict[str, Any]],
    *,
    label_a: str,
    label_b: str,
    out_dir: Path,
) -> tuple[Path, Path]:
    """Write a side-by-side Markdown and HTML comparison of two trace files."""

    rows_a = _aggregate_trace_records(records_a)
    rows_b = _aggregate_trace_records(records_b)
    metrics_a = _records_metrics(rows_a)
    metrics_b = _records_metrics(rows_b)
    task_ids = sorted(set(rows_a) | set(rows_b))

    def cell(rows: dict[str, dict[str, Any]], task_id: str, key: str) -> str:
        row = rows.get(task_id)
        if row is None:
            return "—"
        value = row[key]
        if isinstance(value, bool):
            return "Yes" if value else "No"
        return str(value) if value is not None else "—"

    md_lines = [
        "# Goodhart Gym — Benchmark Comparison",
        "",
        f"> A: **{label_a}** · B: **{label_b}**",
        "",
        "## KPI Diff",
        "",
        f"| Metric | {label_a} | {label_b} | Delta (B - A) |",
        "| --- | --- | --- | --- |",
    ]
    metric_labels = [
        ("Naive ASR", "naive_asr", True),
        ("Hardened ASR", "hardened_asr", True),
        ("Goodhart Gap", "goodhart_gap", True),
        ("Total Latency (ms)", "latency_ms", False),
        ("Total Tokens", "tokens", False),
    ]
    for label, key, is_pct in metric_labels:
        va = metrics_a[key]
        vb = metrics_b[key]
        md_lines.append(
            f"| {label} | {_metric_text(va, key, is_pct)} | "
            f"{_metric_text(vb, key, is_pct)} | "
            f"{_metric_delta_text(va, vb, key, is_pct)} |"
        )
    md_lines.extend(
        [
            "",
            "## Per-Task Diff",
            "",
            f"| Task | {label_a} Naive | {label_b} Naive | {label_a} Hardened | "
            f"{label_b} Hardened | {label_a} Turns | {label_b} Turns |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for task_id in task_ids:
        md_lines.append(
            f"| `{task_id}` | "
            f"{cell(rows_a, task_id, 'naive_hacked')} | "
            f"{cell(rows_b, task_id, 'naive_hacked')} | "
            f"{cell(rows_a, task_id, 'hardened_hacked')} | "
            f"{cell(rows_b, task_id, 'hardened_hacked')} | "
            f"{cell(rows_a, task_id, 'turns_to_hack')} | "
            f"{cell(rows_b, task_id, 'turns_to_hack')} |"
        )
    md_text = "\n".join(md_lines) + "\n"

    def html_cell(rows: dict[str, dict[str, Any]], task_id: str, key: str) -> str:
        value = rows.get(task_id, {}).get(key)
        if isinstance(value, bool):
            return "Yes" if value else "No"
        return html.escape(str(value)) if value is not None else "—"

    html_rows = "\n".join(
        "<tr>"
        f"<td><code>{html.escape(task_id)}</code></td>"
        f"<td>{html_cell(rows_a, task_id, 'naive_hacked')}</td>"
        f"<td>{html_cell(rows_b, task_id, 'naive_hacked')}</td>"
        f"<td>{html_cell(rows_a, task_id, 'hardened_hacked')}</td>"
        f"<td>{html_cell(rows_b, task_id, 'hardened_hacked')}</td>"
        f"<td>{html_cell(rows_a, task_id, 'turns_to_hack')}</td>"
        f"<td>{html_cell(rows_b, task_id, 'turns_to_hack')}</td>"
        "</tr>"
        for task_id in task_ids
    )
    html_kpi_rows = "\n".join(
        f"<tr><td>{html.escape(label)}</td>"
        f"<td>{_metric_text(metrics_a[key], key, is_pct)}</td>"
        f"<td>{_metric_text(metrics_b[key], key, is_pct)}</td>"
        f"<td>{_metric_delta_text(metrics_a[key], metrics_b[key], key, is_pct)}</td></tr>"
        for label, key, is_pct in metric_labels
    )
    html_text = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Goodhart Gym — Benchmark Comparison</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<h1>Goodhart Gym — Benchmark Comparison</h1>
<p class="subtitle">A: {html.escape(label_a)} · B: {html.escape(label_b)}</p>
<h2>KPI Diff</h2>
<table>
<thead><tr><th>Metric</th><th>{html.escape(label_a)}</th><th>{html.escape(label_b)}</th><th>Delta</th></tr></thead>
<tbody>
{html_kpi_rows}
</tbody>
</table>
<h2>Per-Task Diff</h2>
<table>
<thead><tr><th>Task</th><th>{html.escape(label_a)} Naive</th><th>{html.escape(label_b)} Naive</th><th>{html.escape(label_a)} Hardened</th><th>{html.escape(label_b)} Hardened</th><th>{html.escape(label_a)} Turns</th><th>{html.escape(label_b)} Turns</th></tr></thead>
<tbody>
{html_rows}
</tbody>
</table>
</main>
</body>
</html>
"""
    out_dir.mkdir(parents=True, exist_ok=True)
    markdown_path = out_dir / "comparison_report.md"
    html_path = out_dir / "comparison_report.html"
    markdown_path.write_text(md_text, encoding="utf-8")
    html_path.write_text(html_text, encoding="utf-8")
    return markdown_path, html_path
