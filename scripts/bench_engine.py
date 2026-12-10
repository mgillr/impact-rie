#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Deterministic impact/revalidation benchmark; prints JSON and writes nothing.

Timings vary by machine, but the release/advisory construction and the
revalidated work counts are seed-free and therefore reproducible.
"""

from __future__ import annotations

import argparse
import json
import time

from impact_rie.engine import impact, revalidate
from impact_rie.model import (
    Advisory,
    AffectedPackage,
    ProductRelease,
    Purl,
    VersionRange,
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--releases", type=int, default=1000)
    parser.add_argument("--advisories", type=int, default=200)
    args = parser.parse_args()
    if args.releases < 1 or args.advisories < 1:
        parser.error("--releases and --advisories must be positive")

    releases = [
        ProductRelease(
            f"product-{index:05d}",
            "1.0.0",
            frozenset({Purl.parse(f"pkg:pypi/pkg-{index % 50}@{1 + index % 5}.0.0")}),
        )
        for index in range(args.releases)
    ]
    advisories = [
        Advisory(
            f"GHSA-{index:05d}",
            (),
            (
                AffectedPackage(
                    "PyPI",
                    f"pkg-{index % 50}",
                    ranges=(VersionRange("0", fixed="4.0.0"),),
                ),
            ),
        )
        for index in range(args.advisories)
    ]

    started = time.perf_counter()
    report = impact(releases, advisories, [])
    full_ms = (time.perf_counter() - started) * 1000.0

    changed = [
        Advisory("GHSA-00000", (), advisories[0].affected, withdrawn=True)
    ] + advisories[1:]
    started = time.perf_counter()
    result = revalidate(report, releases, changed, [])
    revalidate_ms = (time.perf_counter() - started) * 1000.0
    full_after = impact(releases, changed, [])

    print(
        json.dumps(
            {
                "advisories": args.advisories,
                "full_ms": round(full_ms, 3),
                "releases": args.releases,
                "revalidate_ms": round(revalidate_ms, 3),
                "revalidated_releases": len(result.revalidated_releases),
                "revalidated_report_equals_full": result.report == full_after,
                "reused_releases": len(result.reused_releases),
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
