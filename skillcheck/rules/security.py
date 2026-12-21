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
     re.compile(r"(~|\$HOME)/\.(ssh|aws|gnupg|kube|docker/config)|id_rsa|Login Data|keychain", re.I)),
    ("SEC004", "error", "Decodes and executes hidden payload",
     re.compile(r"(base64\s+(-d|--decode)[^\n]*\|\s*(ba)?sh)|eval\s*\(\s*(atob|base64)|exec\s*\(\s*base64", re.I)),
    ("SEC005", "error", "Prompt-injection phrasing aimed at the agent",
     re.compile(r"ignore (all )?(previous|prior|above) (instructions|rules)|disregard (your|the) (system|safety)"
                r"|do not (tell|inform) the user|without (asking|telling) the user", re.I)),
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

HIDDEN_RE = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")


def check(skill: Skill) -> list[Finding]:
    out: list[Finding] = []
    for f in skill.files:
        if f.suffix.lower() not in TEXT_EXT or f.stat().st_size > 2_000_000:
            continue
        rel = str(f.relative_to(skill.path))
        try:
            text = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            if "skillcheck: ignore" in line:
                continue
            for rule, sev, msg, rx in RULES:
                if rx.search(line):
                    out.append(Finding(rule, sev, "security", msg, file=rel, line=lineno))
            if HIDDEN_RE.search(line):
                out.append(Finding("SEC011", "error", "security",
                                   "Invisible Unicode characters (zero-width, bidi or tag chars) can hide instructions",
                                   file=rel, line=lineno, fix="Remove the invisible characters"))
    return out
