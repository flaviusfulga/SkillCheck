"""Parse a skill folder: SKILL.md frontmatter, body and bundled files."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n?(.*)\Z", re.DOTALL)


@dataclass
class Skill:
    path: Path
    raw: str = ""
    meta: dict = field(default_factory=dict)
    body: str = ""
    body_offset: int = 0  # line number where body starts (1-based)
    has_frontmatter: bool = False
    files: list[Path] = field(default_factory=list)

    @property
    def name(self) -> str:
        return str(self.meta.get("name") or self.path.name)

    @property
    def description(self) -> str:
        return str(self.meta.get("description") or "")

    @property
    def skill_md(self) -> Path:
        return self.path / "SKILL.md"


def _parse_scalar(value: str):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    if value.lower() in ("true", "false"):
        return value.lower() == "true"
    return value


def parse_frontmatter(text: str) -> dict:
    """Minimal YAML subset parser: key: value, folded/literal blocks, simple lists.

    Zero dependencies on purpose, so skillcheck runs anywhere Python runs.
    """
    meta: dict = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        m = re.match(r"^([A-Za-z0-9_\-]+)\s*:\s*(.*)$", line)
        if not m:
            i += 1
            continue
        key, rest = m.group(1), m.group(2)
        if rest.strip() in ("|", ">", "|-", ">-", ""):
            block, i = [], i + 1
            while i < len(lines) and (lines[i].startswith((" ", "\t")) or not lines[i].strip()):
                block.append(lines[i].strip())
                i += 1
            if block and all(b.startswith("- ") or not b for b in block) and rest.strip() == "":
                meta[key] = [_parse_scalar(b[2:]) for b in block if b]
            elif block:
                joiner = "\n" if rest.strip().startswith("|") else " "
                meta[key] = joiner.join(b for b in block if b).strip()
            else:
                meta[key] = ""
            continue
        meta[key] = _parse_scalar(rest)
        i += 1
    return meta


def load_skill(path: Path) -> Skill:
    path = Path(path)
    skill = Skill(path=path)
    md = path / "SKILL.md"
    if md.is_file():
        skill.raw = md.read_text(encoding="utf-8", errors="replace")
        m = FRONTMATTER_RE.match(skill.raw)
        if m:
            skill.has_frontmatter = True
            skill.meta = parse_frontmatter(m.group(1))
            skill.body = m.group(2)
            skill.body_offset = m.group(1).count("\n") + 3
        else:
            skill.body = skill.raw
            skill.body_offset = 1
    skill.files = sorted(p for p in path.rglob("*") if p.is_file() and ".git" not in p.parts)
    return skill


def discover(root: Path) -> list[Path]:
    """Return every folder under root that contains a SKILL.md."""
    root = Path(root)
    if (root / "SKILL.md").is_file():
        return [root]
    return sorted({p.parent for p in root.rglob("SKILL.md") if ".git" not in p.parts})
