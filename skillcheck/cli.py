from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, report
from .engine import scan

FORMATS = {"text": report.text, "json": report.as_json, "markdown": report.markdown,
           "sarif": report.sarif, "badge": report.badge}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="skillcheck",
        description="Lint, security-scan and context-budget Agent Skills (SKILL.md) "
                    "for Claude Code, Codex, Cursor, Gemini CLI and other agents.")
    p.add_argument("paths", nargs="*", default=["."], help="Skill folder(s) or a folder of skills")
    p.add_argument("-f", "--format", choices=FORMATS, default="text")
    p.add_argument("-o", "--output", help="Write report to file instead of stdout")
    p.add_argument("--fail-on", choices=["error", "warning", "never"], default="error",
                   help="Exit 1 when a finding at this level or above exists (default: error)")
    p.add_argument("--min-score", type=int, default=0, help="Exit 1 if any skill scores below this")
    p.add_argument("--disable", default="", help="Comma-separated rule IDs to skip, e.g. QLT002,CTX004")
    p.add_argument("--collision-threshold", type=float, default=0.45)
    p.add_argument("--version", action="version", version=f"skillcheck {__version__}")
    a = p.parse_args(argv)

    disabled = {x.strip() for x in a.disable.split(",") if x.strip()}
    reports = []
    for path in a.paths:
        if not Path(path).exists():
            print(f"skillcheck: path not found: {path}", file=sys.stderr)
            return 2
        reports.extend(scan(Path(path), a.collision_threshold, disabled))
    if not reports:
        print("skillcheck: no SKILL.md found", file=sys.stderr)
        return 2

    out = FORMATS[a.format](reports)
    if a.output:
        Path(a.output).write_text(out + "\n", encoding="utf-8")
    else:
        print(out)

    levels = {"error": {"error"}, "warning": {"error", "warning"}, "never": set()}[a.fail_on]
    failed = any(f.severity in levels for r in reports for f in r.findings)
    failed |= any(r.score < a.min_score for r in reports)
    return 1 if failed else 0
