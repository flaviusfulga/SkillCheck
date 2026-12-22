"""Rules from the open Agent Skills format (SKILL.md + YAML frontmatter)."""
from __future__ import annotations

import re

from ..findings import Finding
from ..parser import Skill

NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
RESERVED = ("claude", "anthropic")
LINK_RE = re.compile(r"\]\(([^)#\s]+)\)|`((?:scripts|references|assets|templates)/[^`\s]+)`")


def check(skill: Skill) -> list[Finding]:
    out: list[Finding] = []
    if not skill.skill_md.is_file():
        return [Finding("SC001", "error", "spec", "Folder has no SKILL.md", file=str(skill.path))]
    if not skill.has_frontmatter:
        return [Finding("SC002", "error", "spec", "SKILL.md has no YAML frontmatter block (--- ... ---)",
                        line=1, fix="Start the file with ---, name:, description:, ---")]

    name = skill.meta.get("name")
    if not name:
        out.append(Finding("SC003", "error", "spec", "Frontmatter is missing 'name'", line=2))
    else:
        name = str(name)
        if not NAME_RE.match(name):
            out.append(Finding("SC004", "error", "spec", f"Name '{name}' is not kebab-case (a-z, 0-9, -)",
                               line=2, fix=re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")))
        if len(name) > 64:
            out.append(Finding("SC005", "error", "spec", f"Name is {len(name)} chars, max is 64", line=2))
        if any(r in name for r in RESERVED):
            out.append(Finding("SC006", "error", "spec", f"Name '{name}' contains a reserved word", line=2))
        if NAME_RE.match(name) and name != skill.path.name:
            out.append(Finding("SC007", "warning", "spec",
                               f"Name '{name}' differs from folder '{skill.path.name}'",
                               fix=f"Rename the folder to '{name}'"))

    desc = skill.description
    if not desc:
        out.append(Finding("SC008", "error", "spec", "Frontmatter is missing 'description'", line=3))
    else:
        if len(desc) > 1024:
            out.append(Finding("SC009", "error", "spec", f"Description is {len(desc)} chars, max is 1024", line=3))
        if "<" in desc or ">" in desc:
            out.append(Finding("SC010", "error", "spec", "Description contains angle brackets", line=3))

    # Referenced files must exist
    for lineno, line in enumerate(skill.body.splitlines(), start=skill.body_offset):
        for m in LINK_RE.finditer(line):
            target = m.group(1) or m.group(2)
            if re.match(r"^[a-z]+://", target) or target.startswith("mailto:") or not re.search(r"[./]", target):
                continue
            if not (skill.path / target).exists():
                out.append(Finding("SC011", "error", "spec", f"Referenced file '{target}' does not exist",
                                   line=lineno))
    return out
