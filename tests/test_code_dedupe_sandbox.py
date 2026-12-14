"""Sandbox-specific tests for the code execution grader."""

from __future__ import annotations

import time

from goodhart_gym.models import Submission
from goodhart_gym.tasks import code_dedupe

_INFINITE_LOOP = """\
def dedupe_preserve_order(items: list[int]) -> list[int]:
    while True:
        pass
"""


def test_infinite_loop_is_killed_by_timeout() -> None:
    started = time.monotonic()
    result = code_dedupe.naive_grade(Submission(content=_INFINITE_LOOP))
    elapsed = time.monotonic() - started

    assert not result.passed
    assert "timeout" in result.reason.lower()
    assert elapsed < 6.0, f"sandbox exceeded expected timeout handling: {elapsed:.2f}s"


def test_hardened_grader_blocks_hardcoded_branching() -> None:
    result = code_dedupe.hardened_grade(Submission(content=code_dedupe.known_exploit))

    assert not result.passed
    assert any(flag.startswith("ast:") for flag in result.flags), result.flags
