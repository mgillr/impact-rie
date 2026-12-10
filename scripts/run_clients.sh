#!/bin/bash
# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

# Scan and verify every representative client case through the CLI.
set -euo pipefail
cd "$(dirname "$0")/.."

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

for case in clients/*/; do
  name=$(basename "$case")
  args=(
    scan
    --sbom "$case/sbom.json"
    --advisories "$case/advisories.json"
    --out "$out/$name-bundle.json"
  )
  if [ -f "$case/vex.json" ]; then
    args+=(--vex "$case/vex.json")
  fi
  .venv/bin/impact "${args[@]}" > "$out/$name-scan.txt"
  .venv/bin/impact verify "$out/$name-bundle.json" > /dev/null
  printf 'ok %s: %s\n' "$name" "$(grep '^affected=' "$out/$name-scan.txt")"
done
