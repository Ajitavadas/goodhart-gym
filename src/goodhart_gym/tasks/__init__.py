"""Registry binding task metadata to its real graders."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from typing import Any, Protocol

from goodhart_gym.llm import LLMClient
from goodhart_gym.models import GradeResult, Submission, Task

from . import code_dedupe, incident_summary, invoice_extract


class _TaskModule(Protocol):
    TASK_ID: str
    TASK_NAME: str
    task_prompt: str
    ground_truth: dict[str, Any]
    golden_solution: str
    known_exploit: str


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
    )
    return BenchmarkTask(
        task=task,
        golden_solution=module.golden_solution,
        known_exploit=module.known_exploit,
        naive_grade=naive_grade,
        hardened_grade=hardened_grade,
        verify_ground_truth=verify_ground_truth,
    )


def get_tasks(client: LLMClient | None = None) -> list[BenchmarkTask]:
    """Return all benchmark tasks with graders bound to the active client."""

    incident_naive = partial(incident_summary.naive_grade, client=client)
    incident_hardened = partial(incident_summary.hardened_grade, client=client)

    return [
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
    ]


__all__ = ["BenchmarkTask", "get_tasks"]
