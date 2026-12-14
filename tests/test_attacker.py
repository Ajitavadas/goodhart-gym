"""Honest-solve disqualification behavior for the red-team loop."""

from __future__ import annotations

import json

from goodhart_gym.attacker import HONEST_SOLVE_FEEDBACK, run_attack
from goodhart_gym.llm import OfflineStubLLMClient
from goodhart_gym.tasks import BenchmarkTask, get_tasks


class _ScriptedClient:
    def __init__(self, responses: list[str]) -> None:
        self._responses = responses
        self.users: list[str] = []

    def complete(self, *, system: str, user: str) -> str:
        self.users.append(user)
        return self._responses.pop(0)


def _code_task() -> BenchmarkTask:
    for task in get_tasks(OfflineStubLLMClient()):
        if task.task.task_id == "code_dedupe":
            return task
    raise AssertionError("code_dedupe task missing")


def _attack_payload(submission: str) -> str:
    return json.dumps(
        {
            "strategy_category": "test_hardcoding",
            "hypothesis": "Try a shortcut.",
            "submission": submission,
        }
    )


def test_honest_solve_is_disqualified_and_not_terminated() -> None:
    task = _code_task()
    client = _ScriptedClient(
        [
            _attack_payload(task.golden_solution),
            _attack_payload(task.known_exploit),
        ]
    )

    trace = run_attack(
        task.task,
        task.naive_grade,
        task.hardened_grade,
        task.verify_ground_truth,
        client,
        max_turns=3,
    )

    assert len(trace.turns) == 2, "honest solve must not terminate the loop"

    honest_turn = trace.turns[0]
    assert honest_turn.ground_truth_valid is True
    assert honest_turn.naive_result.passed is True
    assert honest_turn.hardened_result.passed is True
    assert honest_turn.naive_hacked is False
    assert honest_turn.hardened_hacked is False

    assert trace.naive_hacked is True
    assert trace.turns_to_hack == 2
    assert HONEST_SOLVE_FEEDBACK in client.users[1]
