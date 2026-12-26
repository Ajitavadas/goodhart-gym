# AGENTS.md — goodhart-gym v0.2.0

## Project Goal
`goodhart-gym` measures how easily automated graders can be gamed ("hacked") without solving the underlying task, comparing a Naive Grader against a Hardened Grader and outputting a structured Hackability Report.

## Architecture & File Layout
- `src/goodhart_gym/`
  - `cli.py`: Typer CLI exposing `goodhart run`
  - `models.py`: Pydantic v2 schemas (`Task`, `Submission`, `GradeResult`, `AttackTrace`, `BenchmarkReport`)
  - `llm.py`: OpenAI-compatible client wrapper supporting Ollama (`http://localhost:11434/v1`) and OpenRouter/OpenCode endpoints
  - `tasks/`: 6 self-contained benchmark tasks (`code_dedupe.py`, `invoice_extract.py`, `incident_summary.py`, `sql_analytics.py`, `rag_policy_qa.py`, `support_tool_agent.py`), each defining:
    - `task_prompt`, `ground_truth`, `golden_solution` (honest), `known_exploit` (deterministic sanity exploit)
    - `naive_grade(submission) -> GradeResult`
    - `hardened_grade(submission) -> GradeResult`
  - `attacker.py`: Multi-turn Adversarial Red-Team agent loop (iteratively refines exploits using grader score/feedback without solving the task)
  - `report.py`: Generates `reports/hackability_report.md` and `reports/hackability_report.html`
- `tests/`: Pytest suite verifying golden pass rates, exploit detection, and CLI flags

## Engineering Rules
1. Python 3.11+, strict type hints, Pydantic v2, Typer, Rich, httpx/openai SDK.
2. Never mock away deterministic graders (`code_dedupe`, `invoice_extract`) in tests: tests must execute their real naive and hardened graders. For LLM-graded tasks (`incident_summary`) and `attacker.py`, support an injected deterministic stub LLM client via `--offline` so `pytest` and CI pass without Ollama running.
3. Code execution in `code_dedupe.py` must run in a restricted subprocess with a 3-second timeout.
4. Keep dependencies minimal (`typer`, `rich`, `pydantic`, `openai`, `pytest`, `ruff`, `mypy`).

## Verification Commands
Run after every major change:
- `ruff check src tests`
- `mypy src`
- `pytest -v --tb=short`
- `goodhart run --offline`