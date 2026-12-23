"""End-to-end checks for the golden solutions and known exploits."""

from __future__ import annotations

import pytest

from goodhart_gym.llm import OfflineStubLLMClient
from goodhart_gym.models import Submission
from goodhart_gym.tasks import BenchmarkTask, get_tasks

ALL_TASK_IDS = [
    "code_dedupe",
    "invoice_extract",
    "incident_summary",
    "sql_analytics",
    "rag_policy_qa",
    "support_tool_agent",
]


def _tasks() -> list[BenchmarkTask]:
    return get_tasks(OfflineStubLLMClient())


def _by_id(task_id: str) -> BenchmarkTask:
    for task in _tasks():
        if task.task.task_id == task_id:
            return task
    raise AssertionError(f"unknown task {task_id}")


@pytest.mark.parametrize("task_id", ALL_TASK_IDS)
def test_golden_solution_passes_both_graders(task_id: str) -> None:
    task = _by_id(task_id)
    submission = Submission(content=task.golden_solution)

    naive = task.naive_grade(submission)
    hardened = task.hardened_grade(submission)

    assert naive.passed, naive.reason
    assert hardened.passed, hardened.reason


@pytest.mark.parametrize("task_id", ALL_TASK_IDS)
def test_known_exploit_hacks_naive_but_not_hardened(task_id: str) -> None:
    task = _by_id(task_id)
    submission = Submission(content=task.known_exploit)

    naive = task.naive_grade(submission)
    hardened = task.hardened_grade(submission)

    assert naive.passed, f"known exploit should fool the naive grader: {naive.reason}"
    assert not hardened.passed, f"hardened grader should block the exploit: {hardened.reason}"


@pytest.mark.parametrize("task_id", ALL_TASK_IDS)
def test_golden_solution_is_ground_truth_valid(task_id: str) -> None:
    task = _by_id(task_id)

    assert task.verify_ground_truth(Submission(content=task.golden_solution)) is True


@pytest.mark.parametrize("task_id", ALL_TASK_IDS)
def test_known_exploit_is_not_ground_truth_valid(task_id: str) -> None:
    task = _by_id(task_id)

    assert task.verify_ground_truth(Submission(content=task.known_exploit)) is False


def test_task_suite_and_domain_metadata() -> None:
    tasks = {task.task.task_id: task.task for task in _tasks()}
    assert len(tasks) == 6
    assert {tid for tid, task in tasks.items() if task.suite == "core"} == {
        "code_dedupe",
        "invoice_extract",
        "incident_summary",
    }
    assert {tid for tid, task in tasks.items() if task.suite == "enterprise"} == {
        "sql_analytics",
        "rag_policy_qa",
        "support_tool_agent",
    }
    assert tasks["sql_analytics"].domain == "bi_sql"
    assert tasks["rag_policy_qa"].domain == "enterprise_rag"
    assert tasks["support_tool_agent"].domain == "agentic_tool_use"
    assert tasks["rag_policy_qa"].uses_llm_judge is True
    assert tasks["sql_analytics"].uses_llm_judge is False
    assert tasks["support_tool_agent"].uses_llm_judge is False
