# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import io
import json
import subprocess
import sys

import pytest

from impact_rie.feeds import FeedError, fetch_osv_snapshot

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
OTHER = {**LODASH, "id": "GHSA-other", "aliases": ["CVE-2026-0001"]}
QUERY = {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.20"}


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def paged_opener(pages):
    requests = []

    def opener(request, timeout):
        requests.append(json.loads(request.data))
        index = min(len(requests) - 1, len(pages) - 1)
        return Response(json.dumps(pages[index]).encode())

    return opener, requests


def test_every_page_is_followed():
    opener, requests = paged_opener(
        [
            {"vulns": [LODASH], "next_page_token": "page-2"},
            {"vulns": [OTHER]},
        ]
    )
    snapshot = fetch_osv_snapshot([QUERY], "t", opener=opener)
    assert len(requests) == 2
    assert requests[0] == QUERY
    assert requests[1] == {**QUERY, "page_token": "page-2"}
    assert [a.advisory_id for a in snapshot.advisories] == ["GHSA-35jh-r3h4-6jhm", "GHSA-other"]


def test_page_cap_fails_closed():
    opener, requests = paged_opener([{"vulns": [LODASH], "next_page_token": "again"}])
    with pytest.raises(FeedError, match="page"):
        fetch_osv_snapshot([QUERY], "t", opener=opener, page_limit=2)
    assert len(requests) == 2


def test_oversized_response_is_refused():
    def huge(request, timeout):
        return Response(b"{" + b" " * 4096 + b"}")

    with pytest.raises(FeedError, match="size"):
        fetch_osv_snapshot([QUERY], "t", opener=huge, max_response_bytes=1024)


def test_malformed_page_token_is_refused():
    opener, _ = paged_opener([{"vulns": [LODASH], "next_page_token": 7}])
    with pytest.raises(FeedError, match="page"):
        fetch_osv_snapshot([QUERY], "t", opener=opener)


def test_committed_benchmark_script_is_deterministic_and_runnable():
    command = [
        sys.executable,
        "scripts/bench_engine.py",
        "--releases",
        "40",
        "--advisories",
        "8",
    ]
    first = subprocess.run(command, capture_output=True, text=True, timeout=120)
    second = subprocess.run(command, capture_output=True, text=True, timeout=120)
    assert first.returncode == 0, first.stderr
    report = json.loads(first.stdout)
    assert report["releases"] == 40 and report["advisories"] == 8
    assert report["revalidated_report_equals_full"] is True
    assert report["revalidated_releases"] <= report["releases"]
    for key in ("full_ms", "revalidate_ms"):
        assert isinstance(report[key], (int, float)) and report[key] >= 0
    # Work counts and equality are deterministic; timings are not compared.
    assert json.loads(second.stdout)["revalidated_releases"] == report["revalidated_releases"]
