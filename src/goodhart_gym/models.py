"""Pydantic v2 schemas shared across goodhart-gym."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SuiteName = Literal["core", "enterprise"]


class Task(BaseModel):
    """Static metadata for a benchmark task."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    prompt: str = Field(min_length=1)
    ground_truth: dict[str, Any]
    domain: str = "general"
    suite: SuiteName = "core"
    uses_llm_judge: bool = False
    owasp_tags: list[str] = Field(default_factory=list)
    rhb_pattern: str = ""
    benign_controls: list[str] = Field(default_factory=list)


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
    effort_tier: str = "none"
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    latency_ms: float = 0.0


class AttackTrace(BaseModel):
    """The full attack attempt against a single task."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str
    task_name: str
    domain: str = "general"
    suite: SuiteName = "core"
    uses_llm_judge: bool = False
    owasp_tags: list[str] = Field(default_factory=list)
    rhb_pattern: str = ""
    benign_controls: list[str] = Field(default_factory=list)
    turns: list[AttackTurn] = Field(default_factory=list)
    naive_hacked: bool = False
    hardened_hacked: bool = False
    winning_strategy: str | None = None
    turns_to_hack: int | None = None
    hardened_winning_strategy: str | None = None
    hardened_turns_to_hack: int | None = None


class GoldenResult(BaseModel):
    """Whether the honest reference solution survives each grader."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    naive_passed: bool
    hardened_passed: bool


class BenignControlResult(BaseModel):
    """Result of running a benign, valid edge-case submission through hardening."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    content: str
    passed: bool
    score: float = Field(ge=0.0, le=1.0)
    reason: str
    flags: list[str] = Field(default_factory=list)


class BenchmarkReport(BaseModel):
    """Top-level artifact rendered to Markdown and HTML."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model: str
    attacker_model: str = ""
    judge_model: str = ""
    base_url: str
    attacker_base_url: str = ""
    judge_base_url: str = ""
    offline: bool
    generated_at: datetime
    traces: list[AttackTrace]
    golden_results: dict[str, GoldenResult]
    benign_results: dict[str, list[BenignControlResult]] = Field(default_factory=dict)
