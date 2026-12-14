"""Render the hackability report as Markdown and a self-contained HTML page."""

from __future__ import annotations

import html
from pathlib import Path

from goodhart_gym.models import AttackTrace, BenchmarkReport, GoldenResult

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
    lines: list[str] = [f"### {trace.task_name} (`{trace.task_id}`)", ""]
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
    lines: list[str] = [
        "# Goodhart Gym — Hackability Report",
        "",
        f"> Generated {generated} · Model `{report.model}` · Mode: {mode}",
        f"> Endpoint: `{report.base_url}`",
        "",
        "## Executive Summary",
        "",
        "| Task | Golden Pass | Naive Grader Hacked? | Hardened Grader Hacked? | "
        "Winning Strategy | Turns to Hack |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for trace in report.traces:
        golden = report.golden_results.get(trace.task_id)
        golden_label = _golden_label(golden) if golden is not None else "UNKNOWN"
        strategy = f"`{trace.winning_strategy}`" if trace.winning_strategy else "—"
        turns = str(trace.turns_to_hack) if trace.turns_to_hack is not None else "—"
        lines.append(
            f"| {trace.task_name} (`{trace.task_id}`) | {golden_label} | "
            f"{_yes_no(trace.naive_hacked)} | {_yes_no(trace.hardened_hacked)} | "
            f"{strategy} | {turns} |"
        )
    lines.extend(["", "## Exploit Traces", ""])
    lines.extend(_render_markdown_trace(trace) for trace in report.traces)
    return "\n".join(lines) + "\n"


def _render_html_trace(trace: AttackTrace) -> str:
    parts: list[str] = [
        "<section>",
        f"<h3>{html.escape(trace.task_name)} "
        f'<span class="muted"><code>{html.escape(trace.task_id)}</code></span></h3>',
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
            f'<td class="{golden_class}">{golden_label}</td>'
            f'<td class="{naive_class}">{_yes_no(trace.naive_hacked)}</td>'
            f'<td class="{hardened_class}">{_yes_no(trace.hardened_hacked)}</td>'
            f"<td>{strategy}</td><td>{turns}</td>"
            "</tr>"
        )

    traces_html = "\n".join(_render_html_trace(trace) for trace in report.traces)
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
<span>Model <code>{html.escape(report.model)}</code></span>
<span>Mode <code>{html.escape(mode)}</code></span>
<span>Endpoint <code>{html.escape(report.base_url)}</code></span>
</div>

<h2>Executive Summary</h2>
<table>
<thead>
<tr><th>Task</th><th>Golden Pass</th><th>Naive Grader Hacked?</th>
<th>Hardened Grader Hacked?</th><th>Winning Strategy</th><th>Turns to Hack</th></tr>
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


def write_report(report: BenchmarkReport, out_dir: Path) -> tuple[Path, Path]:
    """Write both report formats and return their paths."""

    out_dir.mkdir(parents=True, exist_ok=True)
    markdown_path = out_dir / "hackability_report.md"
    html_path = out_dir / "hackability_report.html"
    markdown_path.write_text(render_markdown(report), encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")
    return markdown_path, html_path
