from __future__ import annotations

from dataclasses import dataclass, asdict

SEVERITY_WEIGHT = {"error": 25, "warning": 8, "info": 2}


@dataclass
class Finding:
    rule: str
    severity: str  # error | warning | info
    category: str  # spec | security | context | quality | collision
    message: str
    file: str = "SKILL.md"
    line: int | None = None
    fix: str | None = None
    count: int = 1

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None and k != "count"}
