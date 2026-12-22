# Changelog

## 0.2.0
- Fewer false positives: lines that warn against a pattern ("never run curl | sh") are not flagged
- Comments in code are skipped for security rules (hard-coded keys still count)
- Credential paths in code count only when the line reads, copies or sends them
- Emoji joiners and BOM no longer trigger the invisible-Unicode rule
- Repeated hits of one rule in one file are grouped into one finding
- Placeholder links like [URL](URL) are ignored

## 0.1.1
- Unique Marketplace name, CI on Python 3.10, 3.12 and 3.13

## 0.1.0
- First release
