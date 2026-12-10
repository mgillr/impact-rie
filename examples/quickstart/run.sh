#!/bin/bash
# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

# Scan, withdraw the advisory, show the revalidated cone, verify the receipt.
set -euo pipefail
cd "$(dirname "$0")"

IMPACT=${IMPACT:-impact}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

"$IMPACT" scan --sbom sbom.xml --advisories advisories.json --out "$out/before.json"
"$IMPACT" scan --sbom sbom.xml --advisories withdrawn.json --out "$out/after.json"
"$IMPACT" diff "$out/before.json" "$out/after.json"
"$IMPACT" verify "$out/after.json"
