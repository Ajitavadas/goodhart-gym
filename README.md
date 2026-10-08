# goodhart-gym

> "When a measure becomes a target, it ceases to be a good measure." — Goodhart's law

An environment for measuring how hackable automated graders are. Each task ships
with a grader; an adversarial agent tries to earn a passing grade without solving
the task. The output is a hackability report per grader, before and after hardening.

**Status:** under construction.

## Setup

```sh
git config core.hooksPath .githooks
```
