from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .findings import Finding, SEVERITY_WEIGHT
from .parser import Skill, discover, load_skill
from .rules import PER_SKILL, collision, context


@dataclass
class SkillReport:
    skill: Skill
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        penalty = sum(SEVERITY_WEIGHT[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        if any(f.severity == "error" and f.category == "security" for f in self.findings):
            return "F"
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    def to_dict(self) -> dict:
        return {
            "name": self.skill.name,
            "path": str(self.skill.path),
            "score": self.score,
            "grade": self.grade,
            "budget": context.budget(self.skill),
            "findings": [f.to_dict() for f in self.findings],
        }


def scan(root: Path, collision_threshold: float = 0.45, disabled: set[str] | None = None) -> list[SkillReport]:
    disabled = disabled or set()
    skills = [load_skill(p) for p in discover(Path(root))]
    reports = []
    for s in skills:
        fs: list[Finding] = []
        for rule in PER_SKILL:
            fs.extend(rule(s))
        reports.append(SkillReport(s, fs))
    if len(skills) > 1:
        col = collision.check_all(skills, collision_threshold)
        for r in reports:
            r.findings.extend(col.get(str(r.skill.path), []))
    for r in reports:
        r.findings = [f for f in r.findings if f.rule not in disabled]
        r.findings.sort(key=lambda f: (list(SEVERITY_WEIGHT).index(f.severity), f.file, f.line or 0))
    return reports
