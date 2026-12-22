---
name: skillcheck
description: Audits Agent Skills for security risks, spec errors, context cost and trigger overlap before they are installed. Use when the user asks to install, review, audit or compare skills, or wants to know if a skill or skill collection is safe.
---

# skillcheck

Scan a skill or a folder of skills before it goes into the user's skills directory.

## Steps

1. Make sure the scanner is available:
   `pip install git+https://github.com/flaviusfulga/SkillCheck`
2. Clone or download the skill into a temporary folder. Do not copy it into the skills directory yet.
3. Run the scan:
   `skillcheck <path-to-skill-or-folder>`
   Use `-f json` when you need to parse the results.
4. Report to the user, per skill:
   - grade (A to F) and score
   - every security error, with file and line
   - always-loaded and on-trigger token cost
   - skills whose descriptions overlap
5. Recommend:
   - grade F with a security error: do not install. Show the user the flagged lines.
   - grades C to D: install only after the user reviews the flagged lines.
   - grades A to B: safe to install from the scanner's point of view.
6. Install only after the user agrees.

## Notes

- The scanner reads files. It never runs the skill's scripts.
- A clean scan lowers risk. It does not prove a skill is safe. Read scripts that need network or credentials.
- See [the rule list](../../README.md) for every rule ID.
