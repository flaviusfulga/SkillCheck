"""Context-budget rules.

Every installed skill puts its name + description in the agent's context.
The SKILL.md body loads when the skill triggers. Large bodies crowd out the
real work, so skills should keep the body lean and move detail to references/.
"""
from __future__ import annotations

from ..findings import Finding
from ..parser import Skill

BODY_TOKEN_WARN = 5_000
BODY_LINE_WARN = 500
DESC_TOKEN_WARN = 200


def estimate_tokens(text: str) -> int:
    # ~4 chars per token for English prose and code. Good enough for budgeting.
    return max(0, round(len(text) / 4))


def check(skill: Skill) -> list[Finding]:
    out: list[Finding] = []
    body_tokens = estimate_tokens(skill.body)
    lines = skill.body.count("\n") + 1
    if body_tokens > BODY_TOKEN_WARN:
        out.append(Finding("CTX001", "warning", "context",
                           f"SKILL.md body is ~{body_tokens:,} tokens (budget {BODY_TOKEN_WARN:,})",
                           fix="Move detail into references/*.md and link to it"))
    if lines > BODY_LINE_WARN:
        out.append(Finding("CTX002", "warning", "context", f"SKILL.md body is {lines} lines (budget {BODY_LINE_WARN})"))
    d = estimate_tokens(skill.description)
    if d > DESC_TOKEN_WARN:
        out.append(Finding("CTX003", "warning", "context",
                           f"Description is ~{d} tokens. It loads in every session, keep it short", line=3))
    has_refs = any(p.parts[len(skill.path.parts)] in ("references", "reference", "docs")
                   for p in skill.files if len(p.parts) > len(skill.path.parts) + 1)
    if body_tokens > 2_500 and not has_refs:
        out.append(Finding("CTX004", "info", "context",
                           "Large body and no references/ folder. Use progressive disclosure"))
    return out


def budget(skill: Skill) -> dict:
    return {
        "always_loaded_tokens": estimate_tokens(skill.name + skill.description),
        "on_trigger_tokens": estimate_tokens(skill.body),
        "bundled_files": len(skill.files),
    }
