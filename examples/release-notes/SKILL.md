---
name: release-notes
description: Writes release notes from git history between two tags. Use when the user asks for a changelog, release notes or a summary of what changed since the last version.
---

# Release notes

1. Run `scripts/commits.sh <from-tag> <to-tag>` to list commits.
2. Group them by type (feat, fix, docs, chore) using [the grouping rules](references/grouping.md).
3. Write one line per change, newest first. Link the PR number when present.
