# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import io
import json

import pytest

from impact_rie.feeds import (
    AliasIndex,
    AdvisorySnapshot,
    FeedError,
    fetch_osv_snapshot,
)
from impact_rie.model import Advisory, AffectedPackage, VersionRange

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

OTHER = {
    "id": "GHSA-2",
    "aliases": ["CVE-2021-23337", "OSV-2026-2"],
    "summary": "Second record sharing an alias",
    "affected": [
        {"package": {"name": "lodash", "ecosystem": "npm"}, "versions": ["4.17.20"]}
    ],
}


def test_snapshot_is_canonical_and_preserves_withdrawal():
    withdrawn = {**OTHER, "withdrawn": "2026-12-09T12:00:00Z"}
    first = AdvisorySnapshot.from_documents("osv", "2026-12-09T00:00:00Z", [LODASH, withdrawn])
    second = AdvisorySnapshot.from_documents("osv", "2026-12-09T00:00:00Z", [withdrawn, LODASH])
    assert first == second
    assert first.digest == second.digest
    assert first.by_id("GHSA-2").withdrawn is True
    assert first.by_id("missing") is None
    assert AdvisorySnapshot.from_dict(first.to_dict()) == first


def test_duplicate_ids_must_agree():
    same = AdvisorySnapshot.from_documents("osv", "t", [LODASH, LODASH])
    assert len(same.advisories) == 1
    conflicting = {**LODASH, "aliases": ["CVE-0000-0000"]}
    with pytest.raises(FeedError, match="conflict"):
        AdvisorySnapshot.from_documents("osv", "t", [LODASH, conflicting])


def test_snapshot_merge_resolves_by_later_observation():
    old = AdvisorySnapshot.from_documents("osv", "2026-01-01T00:00:00Z", [LODASH])
    withdrawn = {**LODASH, "withdrawn": "2026-06-01T00:00:00Z"}
    new = AdvisorySnapshot.from_documents("osv", "2026-06-01T00:00:00Z", [withdrawn, OTHER])
    merged = old.merge(new)
    assert merged.by_id("GHSA-35jh-r3h4-6jhm").withdrawn is True
    assert merged.by_id("GHSA-2") is not None
    assert merged.fetched_at == "2026-06-01T00:00:00Z"
    assert old.merge(new) == new.merge(old)
    with pytest.raises(FeedError, match="conflict"):
        old.merge(
            AdvisorySnapshot.from_documents(
                "osv",
                "2026-01-01T00:00:00Z",
                [{**LODASH, "summary": "different at equal time"}],
            )
        )


def test_alias_index_resolves_transitively_and_case_insensitively():
    snapshot = AdvisorySnapshot.from_documents("osv", "t", [LODASH, OTHER])
    index = AliasIndex.from_advisories(snapshot.advisories)
    assert index.resolve("cve-2021-23337") == ("GHSA-2", "GHSA-35jh-r3h4-6jhm")
    assert index.resolve("OSV-2026-2") == ("GHSA-2", "GHSA-35jh-r3h4-6jhm")
    assert index.resolve("GHSA-35jh-r3h4-6jhm") == ("GHSA-2", "GHSA-35jh-r3h4-6jhm")
    assert index.resolve("CVE-0000-0000") == ()
    assert index.merge(AliasIndex.from_advisories([Advisory("NEW-1", (), (AffectedPackage("npm", "x", versions=frozenset({"1"})),))])).resolve("NEW-1") == ("NEW-1",)


def test_malformed_api_responses_are_rejected():
    with pytest.raises(FeedError):
        AdvisorySnapshot.from_documents("osv", "t", [{"id": "X"}])
    with pytest.raises(FeedError):
        AdvisorySnapshot.from_documents("", "t", [LODASH])
    with pytest.raises(FeedError):
        AdvisorySnapshot.from_documents("osv", "", [LODASH])


def test_fetch_uses_injected_transport_and_commits_the_snapshot():
    requests = []

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def opener(request, timeout):
        requests.append(json.loads(request.data))
        return Response(json.dumps({"vulns": [LODASH]}).encode())

    snapshot = fetch_osv_snapshot(
        [{"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.20"}],
        "2026-12-09T00:00:00Z",
        opener=opener,
    )
    assert requests == [{"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.20"}]
    assert snapshot.by_id("GHSA-35jh-r3h4-6jhm") is not None
    assert snapshot.digest

    def broken(request, timeout):
        return Response(b'{"unexpected": true}')

    with pytest.raises(FeedError):
        fetch_osv_snapshot([{"package": {"name": "x", "ecosystem": "npm"}}], "t", opener=broken)



