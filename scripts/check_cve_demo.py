#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Assert that a generated evidence bundle contains the demo's real CVE finding."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def affected_advisories(bundle: dict[str, Any], cve: str) -> tuple[str, ...]:
    """Return advisory IDs with this CVE alias that are classified affected."""

    wanted = cve.upper()
    matching = {
        advisory["advisory_id"]
        for advisory in bundle.get("advisories", [])
        if wanted in {alias.upper() for alias in advisory.get("aliases", [])}
    }
    if not matching:
        raise ValueError(f"bundle contains no advisory alias for {wanted}")

    affected = tuple(
        sorted(
            {
                finding["advisory_id"]
                for finding in bundle.get("report", {}).get("findings", [])
                if finding.get("advisory_id") in matching
                and finding.get("status") == "affected"
            }
        )
    )
    if not affected:
        raise ValueError(f"{wanted} is present but has no affected finding")
    return affected


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("usage: check_cve_demo.py BUNDLE.json CVE-ID", file=sys.stderr)
        return 2
    try:
        bundle = json.loads(Path(args[0]).read_text(encoding="utf-8"))
        records = affected_advisories(bundle, args[1])
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        print(f"client CVE demo failed: {error}", file=sys.stderr)
        return 1
    print(f"verified {args[1].upper()} as affected via {', '.join(records)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
