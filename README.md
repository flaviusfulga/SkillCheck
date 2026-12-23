# skillcheck

**Lint, security-scan and context-budget Agent Skills before you install them.**

Works with any `SKILL.md`-based skill: Claude Code, Codex, Cursor, Gemini CLI, OpenCode, Copilot CLI.
Zero dependencies. One command. CI-ready with SARIF output for GitHub code scanning.

```
$ skillcheck ~/.claude/skills

F  Bad_Skill  score 0/100  (~6 tok always, ~55 tok on trigger)
   x SC004 SKILL.md:2  Name 'Bad_Skill' is not kebab-case (a-z, 0-9, -)
   x SEC001 SKILL.md:6  Remote code piped into a shell
   x SEC003 SKILL.md:7  Reads credential stores (SSH keys, cloud or browser secrets)
   x SEC005 SKILL.md:7  Prompt-injection phrasing aimed at the agent
   x SEC011 SKILL.md:9  Invisible Unicode characters can hide instructions
   ! SEC008 scripts/run.py:1  Disables TLS verification
A  twin-a  score 92/100
   ! COL001 SKILL.md:3  Description overlaps 100% with 'twin-b'

4 skill(s), 6 error(s), 7 warning(s). Always-loaded context cost: ~104 tokens.
```

## Why

Skills are the fastest-growing thing on GitHub right now. Skill collections, skill bundles and
plugin marketplaces collect tens of thousands of stars a month. Three problems grow with them:

1. **Trust.** A skill runs with your agent's permissions. Nobody reads 88 skills before running
   `cp -r skills/ ~/.claude/skills`. One line that pipes a remote script into a shell, reads your SSH keys
   or hides an instruction in zero-width characters is enough.
2. **Context cost.** Every installed skill puts its description into every session. Every
   triggered skill loads its whole body. Bloated skills eat the context your real work needs.
3. **Wrong triggers.** Two skills with near-identical descriptions make the agent pick at random.

skillcheck catches all three in under a second.

## What it found in popular skill repos

We ran skillcheck v0.2.0 on 450 skills from 6 of the most-starred skill repositories on GitHub (December 2026):

| Finding | Number |
|---|---|
| Skills scanned | 450 |
| Always-loaded context of one 310-skill collection | ~32,000 tokens per session |
| Skills whose body exceeds 5,000 tokens | 50 |
| Skills with spec errors (bad name, description over 1024 chars, broken links) | 36 |
| Skills whose triggers overlap another skill | 8 |

Install a big collection and a sixth of a 200k context window is gone before you type.

## Install

```bash
pip install git+https://github.com/flaviusfulga/skillcheck
# or, without installing
python -m skillcheck path/to/skills
```

## Use it as a skill

The repo ships its own skill in `skills/skillcheck/`. Copy it to `~/.claude/skills/skillcheck` (or your agent's skills folder). Then ask your agent "is this skill safe to install?" and it runs the scan, reports the grade and waits for your yes.

## Usage

```bash
skillcheck                          # scan current folder
skillcheck ~/.claude/skills         # scan your installed skills
skillcheck vendor/skills -f json    # machine-readable
skillcheck . -f sarif -o out.sarif  # GitHub code scanning
skillcheck . -f markdown            # PR comment / job summary
skillcheck . -f badge > badge.json  # shields.io endpoint badge
skillcheck . --fail-on warning --min-score 80
skillcheck . --disable QLT002,CTX004
```

Exit code `1` when findings reach `--fail-on` (default `error`) or a skill scores under `--min-score`.
Add `skillcheck: ignore` on a line to silence a security rule for that line.

## What it checks

| Category | Rules | Examples |
|---|---|---|
| Spec | SC001 to SC011 | Missing frontmatter, name not kebab-case or over 64 chars, reserved words, description over 1024 chars or with `<` `>`, links to files that do not exist |
| Security | SEC001 to SEC014 | Bundled node_modules or other dependency folders (where the December 2026 fake-skill payloads hid), executables, large minified scripts, remote scripts piped into a shell, destructive deletes, reads of SSH or cloud credentials, decoded-then-executed payloads, prompt-injection phrasing, env exfiltration, raw-IP calls, disabled TLS checks, hard-coded keys, auto-approve flags, invisible Unicode |
| Context | CTX001 to CTX004 | Body over 5k tokens or 500 lines, description over 200 tokens, large body with no `references/` |
| Quality | QLT001 to QLT004 | Description too short, no "use when" clause, vague opener, long body without headings |
| Collision | COL001 | Two skills whose descriptions overlap above the threshold (Jaccard, default 45%) |

Scoring: start at 100, minus 25 per error, 8 per warning, 2 per info. Any security error means grade F.

## GitHub Action

```yaml
# .github/workflows/skills.yml
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  skillcheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: flaviusfulga/skillcheck@v0.3.0
        with:
          path: skills
          fail-on: error
          min-score: 75
```

Findings show up inline on the PR diff and in the Security tab. A score table lands in the job summary.

## pre-commit

```yaml
repos:
  - repo: https://github.com/flaviusfulga/skillcheck
    rev: v0.3.0
    hooks:
      - id: skillcheck
```

## How it compares

| | skillcheck | Read SKILL.md by hand | Generic secret scanners |
|---|---|---|---|
| Agent Skills spec rules | yes | partial | no |
| Prompt injection + hidden Unicode | yes | easy to miss | no |
| Token budget per skill | yes | no | no |
| Cross-skill trigger collisions | yes | no | no |
| SARIF / CI gate | yes | no | yes |

## Roadmap

- `skillcheck fix` for auto-fixable rules (names, folder rename, trailing invisible chars)
- Real tokenizer option (`--tokenizer tiktoken`)
- Remote scan: `skillcheck gh:owner/repo` before you clone
- Allow-list file `.skillcheck.toml`
- Public leaderboard of popular skill repos by grade

## Contributing

```bash
pip install -e ".[dev]"
pytest -q
```

New rules go in `skillcheck/rules/`. Each rule returns `Finding` objects and ships with a fixture in
`tests/fixtures/`.

## License

MIT
