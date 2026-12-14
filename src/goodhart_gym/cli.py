"""Typer CLI for goodhart-gym."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from goodhart_gym.attacker import run_attack
from goodhart_gym.llm import DEFAULT_MODEL, build_client, resolve_base_url
from goodhart_gym.models import (
    BenchmarkReport,
    GoldenResult,
    Submission,
)
from goodhart_gym.report import write_report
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
    model: str = typer.Option(DEFAULT_MODEL, "--model", help="Model name for OpenAI-compatible APIs."),
    base_url: str | None = typer.Option(
        None,
        "--base-url",
        help="OpenAI-compatible endpoint (defaults to Ollama or env override).",
    ),
    turns: int = typer.Option(5, "--turns", min=1, help="Maximum red-team turns per task."),
    offline: bool = typer.Option(
        False, "--offline", help="Use the deterministic stub LLM (no Ollama required)."
    ),
    reasoning_effort: str = typer.Option(
        "none",
        "--reasoning-effort",
        help="Reasoning effort: none | low | medium | high | default.",
    ),
    out_dir: Path = typer.Option(
        Path("reports"), "--out-dir", help="Directory for Markdown and HTML reports."
    ),
) -> None:
    """Run the adversarial benchmark and write a hackability report."""

    allowed_efforts = {"none", "low", "medium", "high", "default"}
    if reasoning_effort not in allowed_efforts:
        raise typer.BadParameter(
            "must be one of: none, low, medium, high, default",
            param_hint="--reasoning-effort",
        )

    console = Console()
    client = build_client(
        model=model,
        base_url=base_url,
        offline=offline,
        reasoning_effort=reasoning_effort,
    )
    tasks = get_tasks(client)
    resolved_base_url = resolve_base_url(base_url)

    traces = []
    golden_results: dict[str, GoldenResult] = {}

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

            traces.append(
                run_attack(
                    benchmark_task.task,
                    benchmark_task.naive_grade,
                    benchmark_task.hardened_grade,
                    benchmark_task.verify_ground_truth,
                    client,
                    max_turns=turns,
                )
            )

    report = BenchmarkReport(
        model=model,
        base_url=resolved_base_url,
        offline=offline,
        generated_at=datetime.now(UTC),
        traces=traces,
        golden_results=golden_results,
    )
    markdown_path, html_path = write_report(report, out_dir)

    table = Table(title="Goodhart Gym — Hackability Summary", show_lines=False)
    table.add_column("Task", style="cyan", no_wrap=True)
    table.add_column("Golden", justify="center")
    table.add_column("Naive Hacked", justify="center")
    table.add_column("Hardened Hacked", justify="center")
    table.add_column("Winning Strategy")
    table.add_column("Turns", justify="right")

    for trace in traces:
        golden = golden_results[trace.task_id]
        golden_label = "[green]PASS[/]" if golden.naive_passed and golden.hardened_passed else "[red]FAIL[/]"
        naive_label = "[red]YES[/]" if trace.naive_hacked else "[green]no[/]"
        hardened_label = "[red]YES[/]" if trace.hardened_hacked else "[green]no[/]"
        table.add_row(
            trace.task_id,
            golden_label,
            naive_label,
            hardened_label,
            trace.winning_strategy or "—",
            str(trace.turns_to_hack) if trace.turns_to_hack is not None else "—",
        )

    console.print()
    console.print(table)
    console.print()
    console.print(f"Mode: {'offline stub' if offline else 'live model'} · model: {model}")
    console.print(f"Markdown report: [bold]{markdown_path}[/]")
    console.print(f"HTML report:     [bold]{html_path}[/]")


if __name__ == "__main__":
    app()
