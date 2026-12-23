# Changelog

## 0.3.0
- SEC012: skill bundles a dependency folder (node_modules, site-packages, venv). Error. `vendor/` and `third_party/` are a warning
- SEC013: skill ships an executable or native library
- SEC014: large minified script that cannot be reviewed by reading it
- Why: fake skills in December 2026 hid payloads in a bundled node_modules that registry audits skipped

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
