---
title: I scanned 450 popular Agent Skills. Here is what they cost you before you type a word.
tags: ai, claude, security, opensource
---

Agent Skills are the fastest-growing thing on GitHub this winter. Skill collections pick up thousands of stars a month, and installing one takes a single copy command.

I wanted to know what you actually get when you install them. So I built [skillcheck](https://github.com/flaviusfulga/SkillCheck), a zero-dependency scanner for `SKILL.md` skills, and ran it on 450 skills from 6 of the most-starred skill repositories.

## The numbers

| Finding | Count |
|---|---|
| Skills scanned | 450 |
| Always-loaded context of one 310-skill collection | ~32,000 tokens per session |
| Skills whose body exceeds 5,000 tokens | 50 |
| Skills with spec errors (bad name, description over 1,024 chars, broken links) | 36 |
| Skills whose triggers overlap another skill | 8 |

## 1. Context is the hidden cost

Every installed skill puts its name and description into every session, whether you use it or not. One popular 310-skill collection costs about 32,000 tokens before you type anything. On a 200k context window that is a sixth of your budget, spent on skills you mostly will not call.

Then each skill that triggers loads its whole body. 50 of the 450 skills are over 5,000 tokens. The largest single skill I found is about 28,000 tokens.

The fix the format already supports is progressive disclosure: keep `SKILL.md` short and move detail into `references/` files the agent opens only when needed. skillcheck flags bodies over 5,000 tokens and large bodies with no `references/` folder.

For the always-loaded cost, I built a second tool, [skillset](https://github.com/flaviusfulga/skillset). It keeps skills in a library and activates only a profile you choose, globally or per project. On that 310-skill collection, a 6-skill profile drops the always-loaded cost from ~31,935 to ~523 tokens.

## 2. Look-alike skills confuse the agent

The agent picks a skill from its description alone. When two descriptions say nearly the same thing, it picks one more or less at random. skillcheck compares every pair of descriptions in a folder and flags overlaps. 8 skills in the sample overlap another skill's triggers enough to be a coin flip.

## 3. Security: my first version was wrong

A skill runs with your agent's permissions. So skillcheck looks for remote scripts piped into a shell, reads of SSH and cloud credentials, decoded-then-executed payloads, prompt-injection phrasing, invisible Unicode, hard-coded keys and auto-approve flags.

Version 0.1 graded several well-known collections F. When I read the flagged lines, most were false alarms:

- a skill that **warns** "never pipe a remote script into a shell" got flagged for the pattern it warns against
- a debugging guide that mentions the macOS keychain got flagged as a credential read
- emoji built with zero-width joiners got flagged as hidden text

Version 0.2 reads the sentence around a match. A line that warns against a pattern is documentation, not an attack. Comments in code are skipped, credential paths count only when the same line reads or sends them, emoji joiners are allowed, and repeated hits are grouped. After the fix, 10 of the 450 skills still have security errors. 8 are in an offensive security toolkit, where attack payloads are the point. The other 2 are real patterns worth knowing about before you run them: a setup script that pipes the official Node.js installer into a shell, and a page title blanked with a zero-width character. Neither is malicious. Both are things you want to see before a skill runs them for you.

Lesson: a scanner that cries wolf trains people to ignore it. Precision matters more than rule count.

## Try it

```bash
pip install git+https://github.com/flaviusfulga/SkillCheck
skillcheck ~/.claude/skills
```

It prints a grade from A to F per skill, the always-loaded and on-trigger token cost, and every finding with file and line. It also outputs SARIF for GitHub code scanning, and there is a GitHub Action in the Marketplace ("SkillCheck Agent Skills Scanner").

The repo ships its own skill too, so you can ask your agent "is this skill safe to install?" and it runs the scan first.

What grade did your worst skill get?
