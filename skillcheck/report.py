from __future__ import annotations

import json
import os
import sys

from . import __version__
from .engine import SkillReport

ICON = {"error": "x", "warning": "!", "info": "i"}
COLOR = {"error": "31", "warning": "33", "info": "36", "A": "32", "B": "32", "C": "33", "D": "33", "F": "31"}


def _c(text: str, key: str, on: bool) -> str:
    return f"\033[{COLOR[key]}m{text}\033[0m" if on else text


def text(reports: list[SkillReport], color: bool | None = None) -> str:
    if color is None:
        color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    lines = []
    for r in reports:
        b = r.to_dict()["budget"]
        lines.append(f"{_c(r.grade, r.grade, color)}  {r.skill.name}  score {r.score}/100  "
                     f"(~{b['always_loaded_tokens']} tok always, ~{b['on_trigger_tokens']} tok on trigger)")
        for f in r.findings:
            loc = f"{f.file}:{f.line}" if f.line else f.file
            lines.append(f"   {_c(ICON[f.severity], f.severity, color)} {f.rule} {loc}  {f.message}")
            if f.fix:
                lines.append(f"      fix: {f.fix}")
    total = len(reports)
    errs = sum(r.count("error") for r in reports)
    warns = sum(r.count("warning") for r in reports)
    always = sum(r.to_dict()["budget"]["always_loaded_tokens"] for r in reports)
    lines.append("")
    lines.append(f"{total} skill(s), {errs} error(s), {warns} warning(s). "
                 f"Always-loaded context cost: ~{always:,} tokens.")
    return "\n".join(lines)


def as_json(reports: list[SkillReport]) -> str:
    return json.dumps({"version": __version__, "skills": [r.to_dict() for r in reports]}, indent=2)


def markdown(reports: list[SkillReport]) -> str:
    out = ["| Grade | Skill | Score | Errors | Warnings | Tokens (always / trigger) |",
           "|---|---|---|---|---|---|"]
    for r in reports:
        b = r.to_dict()["budget"]
        out.append(f"| {r.grade} | `{r.skill.name}` | {r.score} | {r.count('error')} | {r.count('warning')} "
                   f"| {b['always_loaded_tokens']} / {b['on_trigger_tokens']} |")
    for r in reports:
        if r.findings:
            out.append(f"\n<details><summary><b>{r.skill.name}</b>: {len(r.findings)} finding(s)</summary>\n")
            for f in r.findings:
                out.append(f"- **{f.severity}** `{f.rule}` {f.file}:{f.line or '-'} {f.message}")
            out.append("\n</details>")
    return "\n".join(out)


def sarif(reports: list[SkillReport]) -> str:
    """SARIF 2.1.0 so findings show up in GitHub code scanning."""
    level = {"error": "error", "warning": "warning", "info": "note"}
    results, rules = [], {}
    for r in reports:
        for f in r.findings:
            rules.setdefault(f.rule, {"id": f.rule, "shortDescription": {"text": f.message[:120]},
                                      "properties": {"category": f.category}})
            uri = os.path.relpath(r.skill.path / f.file).replace(os.sep, "/")
            loc = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
            if f.line:
                loc["physicalLocation"]["region"] = {"startLine": f.line}
            results.append({"ruleId": f.rule, "level": level[f.severity],
                            "message": {"text": f.message + (f" Fix: {f.fix}" if f.fix else "")},
                            "locations": [loc]})
    doc = {"version": "2.1.0",
           "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "skillcheck", "version": __version__,
                                         "informationUri": "https://github.com/flaviusfulga/skillcheck",
                                         "rules": list(rules.values())}},
                     "results": results}]}
    return json.dumps(doc, indent=2)


def badge(reports: list[SkillReport]) -> str:
    """shields.io endpoint JSON."""
    worst = min(reports, key=lambda r: r.score) if reports else None
    grade = worst.grade if worst else "?"
    color = {"A": "brightgreen", "B": "green", "C": "yellow", "D": "orange", "F": "red"}.get(grade, "lightgrey")
    return json.dumps({"schemaVersion": 1, "label": "skillcheck", "message": grade, "color": color})
