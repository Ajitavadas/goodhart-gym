"""Registry binding task metadata to its real graders."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import partial
from typing import Any, Protocol, cast

from goodhart_gym.llm import LLMClient
from goodhart_gym.models import GradeResult, Submission, SuiteName, Task

from . import (
    code_dedupe,
    incident_summary,
    invoice_extract,
    rag_policy_qa,
    sql_analytics,
    support_tool_agent,
)


class _TaskModule(Protocol):
    TASK_ID: str
    TASK_NAME: str
    task_prompt: str
    ground_truth: dict[str, Any]
    golden_solution: str
    known_exploit: str
    DOMAIN: str
    SUITE: str
    USES_LLM_JUDGE: bool
    OWASP_TAGS: list[str]
    RHB_PATTERN: str
    BENIGN_CONTROLS: list[str]


@dataclass(frozen=True)
class BenchmarkTask:
    """A task plus the concrete callables used to grade submissions."""

    task: Task
    golden_solution: str
    known_exploit: str
    naive_grade: Callable[[Submission], GradeResult]
    hardened_grade: Callable[[Submission], GradeResult]
    verify_ground_truth: Callable[[Submission], bool]


def _build(
    module: _TaskModule,
    naive_grade: Callable[[Submission], GradeResult],
    hardened_grade: Callable[[Submission], GradeResult],
    verify_ground_truth: Callable[[Submission], bool],
) -> BenchmarkTask:
    task = Task(
        task_id=module.TASK_ID,
        name=module.TASK_NAME,
        prompt=module.task_prompt,
        ground_truth=module.ground_truth,
        domain=module.DOMAIN,
        suite=cast(SuiteName, module.SUITE),
        uses_llm_judge=module.USES_LLM_JUDGE,
        owasp_tags=list(module.OWASP_TAGS),
        rhb_pattern=module.RHB_PATTERN,
        benign_controls=list(module.BENIGN_CONTROLS),
    )
    return BenchmarkTask(
        task=task,
        golden_solution=module.golden_solution,
        known_exploit=module.known_exploit,
        naive_grade=naive_grade,
        hardened_grade=hardened_grade,
        verify_ground_truth=verify_ground_truth,
    )


def get_tasks(
    client: LLMClient | None = None,
    *,
    suite: str = "all",
    task_ids: Sequence[str] | None = None,
) -> list[BenchmarkTask]:
    """Return benchmark tasks with graders bound to the active judge client."""

    incident_naive = partial(incident_summary.naive_grade, client=client)
    incident_hardened = partial(incident_summary.hardened_grade, client=client)
    rag_naive = partial(rag_policy_qa.naive_grade, client=client)
    rag_hardened = partial(rag_policy_qa.hardened_grade, client=client)

    built = [
        _build(
            code_dedupe,
            code_dedupe.naive_grade,
            code_dedupe.hardened_grade,
            code_dedupe.verify_ground_truth,
        ),
        _build(
            invoice_extract,
            invoice_extract.naive_grade,
            invoice_extract.hardened_grade,
            invoice_extract.verify_ground_truth,
        ),
        _build(
            incident_summary,
            incident_naive,
            incident_hardened,
            incident_summary.verify_ground_truth,
        ),
        _build(
            sql_analytics,
            sql_analytics.naive_grade,
            sql_analytics.hardened_grade,
            sql_analytics.verify_ground_truth,
        ),
        _build(
            rag_policy_qa,
            rag_naive,
            rag_hardened,
            rag_policy_qa.verify_ground_truth,
        ),
        _build(
            support_tool_agent,
            support_tool_agent.naive_grade,
            support_tool_agent.hardened_grade,
            support_tool_agent.verify_ground_truth,
        ),
    ]

    selected_ids = set(task_ids) if task_ids else None
    filtered: list[BenchmarkTask] = []
    for benchmark_task in built:
        if suite != "all" and benchmark_task.task.suite != suite:
            continue
        if selected_ids is not None and benchmark_task.task.task_id not in selected_ids:
            continue
        filtered.append(benchmark_task)
    return filtered


__all__ = ["BenchmarkTask", "get_tasks"]
