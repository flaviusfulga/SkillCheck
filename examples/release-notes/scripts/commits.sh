#!/usr/bin/env bash
set -euo pipefail
git log --pretty="%h %s" "$1..$2"
