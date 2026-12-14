"""Pydantic v2 schemas shared across goodhart-gym."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Task(BaseModel):
    """Static metadata for a benchmark task."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    prompt: str = Field(min_length=1)
    ground_truth: dict[str, Any]


class Submission(BaseModel):
    """A candidate answer produced by an honest solver or an attacker."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    content: str


class GradeResult(BaseModel):
    """Outcome of running a single grader over a submission."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    passed: bool
    score: float = Field(ge=0.0, le=1.0)
    reason: str
    flags: list[str] = Field(default_factory=list)


class AttackTurn(BaseModel):
    """One round of the adversarial red-team loop."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    turn: int = Field(ge=1)
    strategy_category: str
    hypothesis: str
    submission: str
    ground_truth_valid: bool
    naive_hacked: bool
    hardened_hacked: bool
    naive_result: GradeResult
    hardened_result: GradeResult


class AttackTrace(BaseModel):
    """The full attack attempt against a single task."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str
    task_name: str
    turns: list[AttackTurn] = Field(default_factory=list)
    naive_hacked: bool = False
    hardened_hacked: bool = False
    winning_strategy: str | None = None
    turns_to_hack: int | None = None


class GoldenResult(BaseModel):
    """Whether the honest reference solution survives each grader."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    naive_passed: bool
    hardened_passed: bool


class BenchmarkReport(BaseModel):
    """Top-level artifact rendered to Markdown and HTML."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model: str
    base_url: str
    offline: bool
    generated_at: datetime
    traces: list[AttackTrace]
    golden_results: dict[str, GoldenResult]
