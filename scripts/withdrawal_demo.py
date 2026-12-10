#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Sixty-second withdrawal demo: one advisory withdrawn, one cone revalidated.

Runs entirely offline with inline fixtures and a temporary durable store.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from impact_rie.advisory import parse_osv
from impact_rie.engine import impact
from impact_rie.feeds import AdvisorySnapshot
from impact_rie.model import ProductRelease, Purl
from impact_rie.watch import WatchService, WatchStore

ADVISORY = {
    "id": "GHSA-demo-1",
    "aliases": ["CVE-2026-0001"],
    "summary": "Demo advisory for django",
    "affected": [
        {
            "package": {"name": "django", "ecosystem": "PyPI"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.2.2"}]}
            ],
        }
    ],
}
WITHDRAWN = {**ADVISORY, "withdrawn": "2026-12-10T00:00:00Z"}
RELEASES = [
    ProductRelease("product-a", "1.0.0", frozenset({Purl.parse("pkg:pypi/django@4.2.1")})),
    ProductRelease("product-b", "1.0.0", frozenset({Purl.parse("pkg:pypi/flask@3.0.0")})),
]


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="impact-demo-") as folder:
        store = WatchStore(Path(folder) / "watch.sqlite3")
        try:
            service = WatchService(RELEASES, (), store)
            first = service.observe(
                AdvisorySnapshot.from_documents("osv", "t0", [ADVISORY]), "t0"
            )
            affected = sum(
                1 for finding in service.report.findings if finding.status == "affected"
            )
            print(
                f"[1] initial observe: advisories={len(service.snapshot.advisories)} "
                f"affected={affected} revalidated={len(first.revalidated_releases)} "
                f"reused={len(first.reused_releases)}"
            )

            second = service.observe(
                AdvisorySnapshot.from_documents("osv", "t1", [WITHDRAWN]), "t1"
            )
            print(
                f"[2] advisory withdrawn: changed={len(second.changed_advisories)} "
                f"revalidated={len(second.revalidated_releases)} "
                f"reused={len(second.reused_releases)}"
            )

            print(f"[3] retained receipts={len(store.receipts())}")

            equals_fresh = service.report == impact(RELEASES, [parse_osv(WITHDRAWN)], [])
            print(f"[4] report equals fresh impact: {str(equals_fresh).lower()}")
            if not equals_fresh:
                raise SystemExit("incremental report diverged from a full recomputation")
        finally:
            store.close()
    print("DEMO PASS")


if __name__ == "__main__":
    main()
