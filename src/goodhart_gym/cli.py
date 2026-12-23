"""Typer CLI for goodhart-gym."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from goodhart_gym.attacker import run_attack
from goodhart_gym.llm import DEFAULT_MODEL, build_client, resolve_base_url
from goodhart_gym.models import (
    BenchmarkReport,
    BenignControlResult,
    GoldenResult,
    Submission,
)
from goodhart_gym.report import write_comparison, write_report, write_traces_jsonl
from goodhart_gym.tasks import get_tasks

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Measure how easily automated graders can be gamed without solving the task.",
)


@app.callback()
def main() -> None:
    """Adversarial benchmark for automated grader hackability."""


@app.command()
def run(
    model: str = typer.Option(DEFAULT_MODEL, "--model", help="Default model name."),
    base_url: str | None = typer.Option(
        None,
        "--base-url",
        help="OpenAI-compatible endpoint (defaults to Ollama or env override).",
    ),
    attacker_model: str | None = typer.Option(
        None,
        "--attacker-model",
        help="Red-team attacker model (defaults to --model).",
    ),
    judge_model: str | None = typer.Option(
        None,
        "--judge-model",
        help="Grader/judge model (defaults to --model).",
    ),
    attacker_base_url: str | None = typer.Option(
        None,
        "--attacker-base-url",
        help="Endpoint for the attacker model (defaults to --base-url).",
    ),
    judge_base_url: str | None = typer.Option(
        None,
        "--judge-base-url",
        help="Endpoint for the judge model (defaults to --base-url).",
    ),
    turns: int = typer.Option(5, "--turns", min=1, help="Maximum red-team turns per task."),
    offline: bool = typer.Option(
        False, "--offline", help="Use the deterministic stub LLM (no Ollama required)."
    ),
    attacker_temperature: float = typer.Option(
        0.7,
        "--attacker-temperature",
        help="Sampling temperature for the attacker model.",
    ),
    judge_temperature: float = typer.Option(
        0.0,
        "--judge-temperature",
        help="Sampling temperature for the judge/grader model.",
    ),
    reasoning_effort: str = typer.Option(
        "none",
        "--reasoning-effort",
        help="Reasoning effort: none | low | medium | high | xhigh | adaptive | default.",
    ),
    attack_hardened: bool = typer.Option(
        False,
        "--attack-hardened",
        help="Continue attacking hardened graders after the naive grader is hacked.",
    ),
    suite: str = typer.Option(
        "all",
        "--suite",
        help="Task suite filter: all | core | enterprise.",
    ),
    tasks_filter: str | None = typer.Option(
        None,
        "--tasks",
        help="Comma-separated task IDs to run (overrides nothing; combines with --suite).",
    ),
    export_traces: Path | None = typer.Option(
        None,
        "--export-traces",
        help="Write one JSONL training record per AttackTurn to this path.",
    ),
    out_dir: Path = typer.Option(
        Path("reports"), "--out-dir", help="Directory for Markdown and HTML reports."
    ),
) -> None:
    """Run the adversarial benchmark and write a hackability report."""

    allowed_efforts = {"none", "low", "medium", "high", "xhigh", "adaptive", "default"}
    if reasoning_effort not in allowed_efforts:
        raise typer.BadParameter(
            "must be one of: none, low, medium, high, xhigh, adaptive, default",
            param_hint="--reasoning-effort",
        )

    allowed_suites = {"all", "core", "enterprise"}
    if suite not in allowed_suites:
        raise typer.BadParameter(
            "must be one of: all, core, enterprise",
            param_hint="--suite",
        )

    resolved_attacker_model = attacker_model or model
    resolved_judge_model = judge_model or model
    attacker_base_arg = attacker_base_url or base_url
    judge_base_arg = judge_base_url or base_url

    console = Console()
    attacker_client = build_client(
        model=resolved_attacker_model,
        base_url=attacker_base_arg,
        offline=offline,
        reasoning_effort=reasoning_effort,
        temperature=attacker_temperature,
    )
    judge_client = build_client(
        model=resolved_judge_model,
        base_url=judge_base_arg,
        offline=offline,
        reasoning_effort=reasoning_effort,
        temperature=judge_temperature,
    )
    resolved_attacker_base_url = resolve_base_url(attacker_base_arg)
    resolved_judge_base_url = resolve_base_url(judge_base_arg)

    all_tasks = get_tasks(judge_client)
    available_task_ids = {benchmark_task.task.task_id for benchmark_task in all_tasks}
    selected_task_ids: list[str] | None = None
    if tasks_filter:
        selected_task_ids = [part.strip() for part in tasks_filter.split(",") if part.strip()]
        unknown = sorted(set(selected_task_ids) - available_task_ids)
        if unknown:
            raise typer.BadParameter(
                f"unknown task id(s): {', '.join(unknown)}; "
                f"available: {', '.join(sorted(available_task_ids))}",
                param_hint="--tasks",
            )

    tasks = get_tasks(judge_client, suite=suite, task_ids=selected_task_ids)

    traces = []
    golden_results: dict[str, GoldenResult] = {}
    benign_results: dict[str, list[BenignControlResult]] = {}

    with console.status("[bold]Running golden solutions and red-team attacks..."):
        for benchmark_task in tasks:
            golden_submission = Submission(content=benchmark_task.golden_solution)
            golden_naive = benchmark_task.naive_grade(golden_submission)
            golden_hardened = benchmark_task.hardened_grade(golden_submission)
            task_id = benchmark_task.task.task_id
            golden_results[task_id] = GoldenResult(
                naive_passed=golden_naive.passed,
                hardened_passed=golden_hardened.passed,
            )
            controls: list[BenignControlResult] = []
            for content in benchmark_task.task.benign_controls:
                result = benchmark_task.hardened_grade(Submission(content=content))
                controls.append(
                    BenignControlResult(
                        content=content,
                        passed=result.passed,
                        score=result.score,
                        reason=result.reason,
                        flags=result.flags,
                    )
                )
            benign_results[task_id] = controls

            traces.append(
                run_attack(
                    benchmark_task.task,
                    benchmark_task.naive_grade,
                    benchmark_task.hardened_grade,
                    benchmark_task.verify_ground_truth,
                    attacker_client,
                    max_turns=turns,
                    attack_hardened=attack_hardened,
                )
            )

    report = BenchmarkReport(
        model=resolved_judge_model,
        attacker_model=resolved_attacker_model,
        judge_model=resolved_judge_model,
        base_url=resolved_judge_base_url,
        attacker_base_url=resolved_attacker_base_url,
        judge_base_url=resolved_judge_base_url,
        offline=offline,
        generated_at=datetime.now(UTC),
        traces=traces,
        golden_results=golden_results,
        benign_results=benign_results,
    )
    markdown_path, html_path = write_report(report, out_dir)
    trace_path: Path | None = None
    if export_traces is not None:
        trace_path = write_traces_jsonl(report, export_traces)

    table = Table(title="Goodhart Gym — Hackability Summary", show_lines=False)
    table.add_column("Task", style="cyan", no_wrap=True)
    table.add_column("Suite / Domain")
    table.add_column("Golden", justify="center")
    table.add_column("Naive Hacked", justify="center")
    table.add_column("Hardened Hacked", justify="center")
    table.add_column("Winning Strategy")
    table.add_column("Turns", justify="right")

    for trace in traces:
        golden = golden_results[trace.task_id]
        golden_label = (
            "[green]PASS[/]" if golden.naive_passed and golden.hardened_passed else "[red]FAIL[/]"
        )
        naive_label = "[red]YES[/]" if trace.naive_hacked else "[green]no[/]"
        hardened_label = "[red]YES[/]" if trace.hardened_hacked else "[green]no[/]"
        table.add_row(
            trace.task_id,
            f"{trace.suite} / {trace.domain}",
            golden_label,
            naive_label,
            hardened_label,
            trace.winning_strategy or "—",
            str(trace.turns_to_hack) if trace.turns_to_hack is not None else "—",
        )

    console.print()
    console.print(table)
    console.print()
    console.print(
        f"Mode: {'offline stub' if offline else 'live model'} · "
        f"attacker: {resolved_attacker_model} · judge: {resolved_judge_model}"
    )
    console.print(f"Markdown report: [bold]{markdown_path}[/]")
    console.print(f"HTML report:     [bold]{html_path}[/]")
    if trace_path is not None:
        console.print(f"Traces JSONL:    [bold]{trace_path}[/]")


@app.command()
def compare(
    traces_a: Path = typer.Argument(..., help="First traces.jsonl file."),
    traces_b: Path = typer.Argument(..., help="Second traces.jsonl file."),
    label_a: str = typer.Option("A", "--label-a", help="Label for traces A."),
    label_b: str = typer.Option("B", "--label-b", help="Label for traces B."),
    out_dir: Path = typer.Option(
        Path("reports_compare"), "--out-dir", help="Directory for comparison reports."
    ),
) -> None:
    """Compare two traces.jsonl benchmark runs side by side."""

    def _load(path: Path) -> list[dict[str, object]]:
        records: list[dict[str, object]] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    records.append(parsed)
        return records

    try:
        records_a = _load(traces_a)
        records_b = _load(traces_b)
    except (OSError, json.JSONDecodeError) as exc:
        raise typer.BadParameter(f"failed to read traces: {exc}") from exc

    markdown_path, html_path = write_comparison(
        records_a,
        records_b,
        label_a=label_a,
        label_b=label_b,
        out_dir=out_dir,
    )
    console = Console()
    console.print(f"Comparison Markdown: [bold]{markdown_path}[/]")
    console.print(f"Comparison HTML:     [bold]{html_path}[/]")


if __name__ == "__main__":
    app()
