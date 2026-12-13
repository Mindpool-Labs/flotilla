#!/usr/bin/env bash
# Allowlist publish-gate & public-voice scanner for Mindpool-Labs/flotilla.
# Run inside the exported OSS repository root to verify zero inside-voice,
# private path, or proprietary leaks before publishing.
set -euo pipefail

ROOT="${1:-.}"
cd "$ROOT"

echo "Scanning public OSS tree at $(pwd)..."

# 1. Forbid internal directories or artifacts
for forbidden in ".claude" "target" "contracts/out" "contracts/cache" "node_modules" "__pycache__"; do
  if [ -e "$forbidden" ]; then
    echo "FAIL: forbidden directory/artifact present: $forbidden" >&2
    exit 1
  fi
done

# 2. Forbid inside-voice, private repo paths, proprietary names, and earnings claims
PATTERNS=(
  "Voice: inside"
  "docs/design/"
  "docs/superpowers/"
  "docs/strategy/"
  "/Users/"
  "Infrastacks"
  "infrastacks"
  "Darkbloom"
  "darkbloom"
  "DefiMentor"
  "KU-6"
  "WG-18"
  "kill-list"
  "guaranteed income"
  "passive income"
  "make money"
  "previously claimed"
)

FAILED=0
for pat in "${PATTERNS[@]}"; do
  if rg -n --fixed-strings --ignore-case --glob '!tools/check-oss-voice.sh' --glob '!.git/**' "$pat" . ; then
    echo "FAIL: forbidden pattern matched: $pat" >&2
    FAILED=1
  fi
done

if [ "$FAILED" -ne 0 ]; then
  echo "Public-voice publish gate FAILED." >&2
  exit 1
fi

echo "PASS: public-voice and clean-room boundary checks passed."
