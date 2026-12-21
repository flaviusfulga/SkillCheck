"""Description quality: the description alone decides whether a skill triggers."""
from __future__ import annotations

import re

from ..findings import Finding
from ..parser import Skill

TRIGGER_CUES = re.compile(r"\b(use (this|when|for|whenever)|when the user|triggers?|invoke when|for tasks)\b", re.I)
VAGUE = re.compile(r"^(a |an |the )?(helpful|useful|general|various|misc|utility|helper)\b", re.I)


def check(skill: Skill) -> list[Finding]:
    out: list[Finding] = []
    d = skill.description.strip()
    if not d:
        return out
    words = len(d.split())
    if words < 8:
        out.append(Finding("QLT001", "warning", "quality",
                           f"Description has {words} words. The agent cannot tell when to use it", line=3,
                           fix="Say what it does AND when to use it, with trigger words users type"))
    if not TRIGGER_CUES.search(d):
        out.append(Finding("QLT002", "info", "quality", "Description does not say when to use the skill", line=3,
                           fix="Add a clause like: 'Use when the user asks to ...'"))
    if VAGUE.search(d):
        out.append(Finding("QLT003", "warning", "quality", "Description opens with a vague word", line=3))
    if not re.search(r"^#{1,3} ", skill.body, re.M) and len(skill.body) > 1500:
        out.append(Finding("QLT004", "info", "quality", "Long body without headings is hard for the agent to scan"))
    return out
