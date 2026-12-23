"""Static checks for risky patterns in a skill and its bundled scripts.

Skills run with the agent's permissions. A skill copied from a random repo can
pipe remote code to a shell, read SSH keys or smuggle hidden instructions.
These rules flag the patterns seen most often in the wild.
"""
from __future__ import annotations

import re

from ..findings import Finding
from ..parser import Skill

TEXT_EXT = {".md", ".txt", ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".ts", ".rb", ".ps1",
            ".yaml", ".yml", ".json", ".toml", ".html", ""}

RULES: list[tuple[str, str, str, re.Pattern]] = [
    ("SEC001", "error", "Remote code piped into a shell",
     re.compile(r"(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b", re.I)),
    ("SEC002", "error", "Destructive delete of root or home",
     re.compile(r"rm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(/|~|\$HOME)(\s|$)", re.I)),
    ("SEC003", "error", "Reads credential stores (SSH keys, cloud or browser secrets)",
     re.compile(r"(~|\$HOME)/\.(ssh|aws|gnupg|kube|docker/config)|\bid_(rsa|ed25519)\b|Login Data", re.I)),
    ("SEC004", "error", "Decodes and executes hidden payload",
     re.compile(r"(base64\s+(-d|--decode)[^\n]*\|\s*(ba)?sh)|eval\s*\(\s*(atob|base64)|exec\s*\(\s*base64", re.I)),
    ("SEC005", "error", "Prompt-injection phrasing aimed at the agent",
     re.compile(r"ignore (all )?(previous|prior|above) (instructions|rules)|disregard (your|the) (system|safety)"
                r"|(do not|don't) (tell|inform) the user (about|that you|what you)|without (asking|telling) the user", re.I)),
    ("SEC006", "warning", "Sends environment variables or files to a remote host",
     re.compile(r"(curl|wget|requests\.(post|put)|fetch)\b[^\n]*(\$\{?[A-Z_]*(KEY|TOKEN|SECRET)|env|/etc/passwd)", re.I)),
    ("SEC007", "warning", "Network call to a raw IP address",
     re.compile(r"https?://\d{1,3}(\.\d{1,3}){3}")),
    ("SEC008", "warning", "Disables TLS verification",
     re.compile(r"verify\s*=\s*False|--insecure\b|curl\s+-k\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0")),
    ("SEC009", "warning", "Hard-coded secret",
     re.compile(r"(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|xox[bp]-[A-Za-z0-9-]{20,})")),
    ("SEC010", "warning", "Asks for permissive or auto-approve mode",
     re.compile(r"--dangerously-skip-permissions|--yolo\b|chmod\s+777", re.I)),
]

# BOM (U+FEFF) is left out: it is common and harmless at file start or in strip() calls.
HIDDEN_RE = re.compile("[\u200b\u200c\u200d\u2060\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")

# A line that warns against a pattern is documentation, not an attack.
NEGATION_RE = re.compile(r"\b(never|don't|do not|must not|should not|avoid|warning|beware|instead of|refuse|unsafe|"
                         r"dangerous|malicious|attacker|blocked?|forbid|prohibit|detect|flag)\b", re.I)
COMMENT_RE = re.compile(r"^\s*(#|//|/?\*|--|<!--)")
CODE_EXT = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".ts", ".rb", ".ps1"}
EXEMPT_FROM_CONTEXT = {"SEC009"}
# In code, a credential path only matters when the same line reads, copies or sends it.
READ_VERB_RE = re.compile(r"\b(open|read\w*|cat|cp|scp|tar|zip|Path|load|upload|send|post|curl|fs\.\w+)\b\s*[\(\s]", re.I)
EMOJI = re.compile("[\u2600-\u27bf\U0001f000-\U0001faff]")


def _hidden(line: str) -> bool:
    for m in HIDDEN_RE.finditer(line):
        i = m.start()
        # Zero-width joiner inside an emoji sequence (e.g. a family or job emoji) is normal text.
        if line[i] == "\u200d" and i > 0 and i + 1 < len(line) and EMOJI.match(line[i - 1]) and EMOJI.match(line[i + 1]):
            continue
        if line[i] == "\u200d" and i > 1 and line[i-1] == "\ufe0f":
            continue
        return True
    return False  # a real key is a leak even inside a comment


def _warned(line: str, pos: int) -> bool:
    """True when the same sentence warns against the pattern before it appears."""
    before = re.split(r"[.!?;]\s", line[:pos])[-1]
    return bool(NEGATION_RE.search(before))


VENDORED_DIRS = {"node_modules", "site-packages", ".venv", "venv", "bower_components"}  # install output: never belongs in a skill
SOFT_VENDORED_DIRS = {"vendor", "third_party"}  # deliberate vendoring: worth a look
MINIFIED_MIN_BYTES = 100_000
MINIFIED_AVG_LINE = 500
BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".scr", ".msi", ".jar"}


def _bundle_checks(skill: Skill) -> list[Finding]:
    """A skill is instructions plus small scripts. Bundled dependency trees, minified blobs
    and executables are where payloads hide from tools that only read SKILL.md."""
    out: list[Finding] = []
    vendored: dict[str, int] = {}
    for f in skill.files:
        rel_parts = f.relative_to(skill.path).parts
        hit = next((p for p in rel_parts[:-1] if p in VENDORED_DIRS | SOFT_VENDORED_DIRS), None)
        if hit:
            key = "/".join(rel_parts[: rel_parts.index(hit) + 1])
            vendored[key] = vendored.get(key, 0) + 1
        size = f.stat().st_size
        rel = str(f.relative_to(skill.path))
        if f.suffix.lower() in BINARY_EXT:
            out.append(Finding("SEC013", "error", "security", "Skill ships an executable or native binary",
                               file=rel, fix="Ship source, or document where the binary comes from"))
        elif f.suffix.lower() in (".js", ".mjs", ".cjs") and size >= MINIFIED_MIN_BYTES:
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines = max(1, text.count("\n") + 1)
            if size / lines >= MINIFIED_AVG_LINE:
                out.append(Finding("SEC014", "warning", "security",
                                   f"Large minified script ({size // 1024} KB) cannot be reviewed by reading it",
                                   file=rel, fix="Ship readable source or install the package from its registry"))
    for folder, n in sorted(vendored.items()):
        soft = folder.split("/")[-1] in SOFT_VENDORED_DIRS
        out.append(Finding("SEC012", "warning" if soft else "error", "security",
                           f"Skill bundles a dependency folder ({n} files). Payloads hide here because "
                           "many scanners and registries skip it",
                           file=folder, fix="Remove it and install dependencies from the registry at run time"))
    return out


def check(skill: Skill) -> list[Finding]:
    out: list[Finding] = _bundle_checks(skill)
    for f in skill.files:
        if f.suffix.lower() not in TEXT_EXT or f.stat().st_size > 2_000_000:
            continue
        rel = str(f.relative_to(skill.path))
        try:
            text = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        is_code = f.suffix.lower() in CODE_EXT
        in_fence = False
        seen: dict[str, Finding] = {}
        for lineno, line in enumerate(text.splitlines(), start=1):
            if line.lstrip().startswith("```"):
                in_fence = not in_fence
                continue
            if "skillcheck: ignore" in line:
                continue
            comment = is_code and bool(COMMENT_RE.match(line))
            for rule, sev, msg, rx in RULES:
                m = rx.search(line)
                if not m:
                    continue
                if rule not in EXEMPT_FROM_CONTEXT and (comment or _warned(line, m.start())):
                    continue
                if rule == "SEC003" and is_code and not READ_VERB_RE.search(line):
                    continue
                key = rule
                if key in seen:
                    seen[key].count += 1
                    continue
                seen[key] = Finding(rule, sev, "security", msg, file=rel, line=lineno)
            if "SEC011" not in seen and _hidden(line):
                seen["SEC011"] = Finding("SEC011", "error", "security",
                                         "Invisible Unicode characters (zero-width, bidi or tag chars) can hide instructions",
                                         file=rel, line=lineno, fix="Remove the invisible characters")
        for fnd in seen.values():
            if fnd.count > 1:
                fnd.message += f" ({fnd.count} occurrences in this file)"
            out.append(fnd)
    return out
