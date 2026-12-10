# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

from pathlib import Path

import pytest

from impact_rie.engine import impact
from impact_rie.feeds import AdvisorySnapshot
from impact_rie.index import ReleaseIndex
from impact_rie.model import (
    Advisory,
    AffectedPackage,
    ProductRelease,
    Purl,
    VersionRange,
)
from impact_rie.watch import WatchError, WatchService, WatchStore

LODASH = {
    "id": "GHSA-35jh-r3h4-6jhm",
    "aliases": ["CVE-2021-23337"],
    "summary": "Command Injection in lodash",
    "affected": [
        {
            "package": {"name": "lodash", "ecosystem": "npm"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
        }
    ],
}


def releases(count=5):
    return [
        ProductRelease(f"product-{i:03d}", "1.0.0", frozenset({Purl.parse(f"pkg:npm/lodash@{4 + i}.0.0")}))
        if i == 0
        else ProductRelease(
            f"product-{i:03d}", "1.0.0", frozenset({Purl.parse(f"pkg:npm/package-{i}@{1 + i}.0.0")})
        )
        for i in range(count)
    ]


def snapshot(documents, fetched_at="2026-12-09T00:00:00Z"):
    return AdvisorySnapshot.from_documents("osv", fetched_at, documents)


def test_release_index_resolves_the_candidate_cone_without_a_full_scan():
    inventory = releases(200)
    index = ReleaseIndex.from_releases(inventory)
    assert len(index.releases()) == 200
    assert index.releases_for_package("npm", "lodash") == ("product-000@1.0.0",)
    assert index.releases_for_package("npm", "absent") == ()
    advisory = Advisory(
        "GHSA-35jh-r3h4-6jhm", (), (AffectedPackage("npm", "lodash", ranges=(VersionRange("0", fixed="4.17.21"),)),)
    )
    assert index.cone_for_advisory(advisory) == ("product-000@1.0.0",)


def test_watch_retains_one_receipt_per_snapshot_and_reopens(tmp_path):
    path = tmp_path / "watch.sqlite3"
    store = WatchStore(path)
    service = WatchService(releases(), (), store)
    first = service.observe(snapshot([LODASH]), "2026-12-09T00:00:00Z")
    assert first is not None
    assert len(first.revalidated_releases) == 5
    assert service.observe(snapshot([LODASH]), "2026-12-09T01:00:00Z") is None

    withdrawn = {**LODASH, "withdrawn": "2026-12-09T02:00:00Z"}
    second = service.observe(snapshot([withdrawn], "2026-12-09T02:00:00Z"), "2026-12-09T02:00:00Z")
    assert second.changed_advisories == ("GHSA-35jh-r3h4-6jhm",)
    assert second.revalidated_releases == ("product-000@1.0.0",)
    assert len(second.reused_releases) == 4
    assert second.indexed_candidates == ("product-000@1.0.0",)
    assert second.report_digest != first.report_digest
    store.close()

    reopened = WatchStore(path)
    try:
        receipts = reopened.receipts()
        assert [receipt.snapshot_digest for receipt in receipts] == [first.snapshot_digest, second.snapshot_digest]
        assert receipts[1] == second
    finally:
        reopened.close()


def test_watch_candidate_index_is_a_bounded_superset_of_revalidation():
    inventory = releases(200)
    store = WatchStore(":memory:")
    service = WatchService(inventory, (), store)
    service.observe(snapshot([LODASH]), "t0")
    changed = {**LODASH, "summary": "updated record"}
    receipt = service.observe(snapshot([changed], "t1"), "t1")
    assert receipt.revalidated_releases == ("product-000@1.0.0",)
    assert receipt.indexed_candidates == ("product-000@1.0.0",)
    assert len(receipt.reused_releases) == 199


def test_watch_receipt_binds_a_report_equal_to_a_full_impact_run():
    inventory = releases()
    store = WatchStore(":memory:")
    service = WatchService(inventory, (), store)
    service.observe(snapshot([LODASH]), "t0")
    withdrawn = {**LODASH, "withdrawn": "2026-12-09T00:00:00Z"}
    receipt = service.observe(snapshot([withdrawn], "t1"), "t1")
    assert receipt.report_digest == service.report_digest
    assert service.report == impact(inventory, snapshot([withdrawn]).advisories)


def test_invalid_watch_inputs_fail_closed(tmp_path):
    with pytest.raises(WatchError):
        WatchService([], (), WatchStore(tmp_path / "empty.sqlite3"))
    store = WatchStore(tmp_path / "ok.sqlite3")
    service = WatchService(releases(2), (), store)
    wrong = AdvisorySnapshot.from_documents("other-source", "t", [LODASH])
    with pytest.raises(WatchError):
        service.observe(wrong, "t")
    with pytest.raises(WatchError):
        service.observe(snapshot([LODASH]), "")
    store.close()
