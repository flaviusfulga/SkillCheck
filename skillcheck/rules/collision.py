"""Detect skills whose descriptions overlap so much the agent may pick the wrong one."""
from __future__ import annotations

import re
from itertools import combinations

from ..findings import Finding
from ..parser import Skill

STOP = set("""a an and are as at be by for from in into is it of on or that the this to use used user
when whenever with you your skill skills any all also can will asks ask wants want""".split())


def tokens(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9][a-z0-9+#.\-]*", text.lower())
    return {w.rstrip(".") for w in words if w not in STOP and len(w) > 2}


def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def check_all(skills: list[Skill], threshold: float = 0.45) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {}
    toks = {s.path: tokens(s.description) for s in skills}
    for a, b in combinations(skills, 2):
        score = jaccard(toks[a.path], toks[b.path])
        if score >= threshold:
            shared = ", ".join(sorted(toks[a.path] & toks[b.path])[:8])
            for x, y in ((a, b), (b, a)):
                out.setdefault(str(x.path), []).append(Finding(
                    "COL001", "warning", "collision",
                    f"Description overlaps {score:.0%} with '{y.name}' (shared: {shared})", line=3,
                    fix="Make the trigger conditions distinct or merge the two skills"))
    return out
