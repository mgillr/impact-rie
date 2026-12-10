# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from impact_rie.advisory import parse_osv
from impact_rie.feeds import (
    AdvisorySnapshot,
    FeedError,
    load_cached_snapshot,
    osv_package_name,
    queries_from_release,
    save_snapshot,
    snapshot_to_osv_documents,
)
from impact_rie.model import ProductRelease, Purl

LODASH = {
    "id": "GHSA-35jh-r3h4-6jhm",
    "aliases": ["CVE-2021-23337"],
    "affected": [
        {
            "package": {"name": "lodash", "ecosystem": "npm"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
        }
    ],
}
SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {"component": {"name": "product-a", "version": "1.0.0"}},
    "components": [
        {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
        {"type": "library", "name": "core", "version": "1.0.0", "purl": "pkg:npm/%40angular/core@1.0.0"},
        {"type": "library", "name": "log4j-core", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
        {"type": "library", "name": "demo", "version": "0.1.0", "purl": "pkg:pypi/demo@0.1.0"},
        {"type": "library", "name": "odd", "version": "1.0", "purl": "pkg:conan/odd@1.0"},
    ],
}


def test_package_names_follow_osv_conventions():
    assert osv_package_name(Purl.parse("pkg:npm/%40angular/core@1.0.0")) == "@angular/core"
    assert osv_package_name(Purl.parse("pkg:npm/lodash@4.17.20")) == "lodash"
    assert osv_package_name(Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")) == "org.apache.logging.log4j:log4j-core"
    assert osv_package_name(Purl.parse("pkg:golang/github.com/acme/lib@1.2.3")) == "github.com/acme/lib"
    assert osv_package_name(Purl.parse("pkg:pypi/Django@4.2.1")) == "Django"
    assert osv_package_name(Purl.parse("pkg:conan/odd@1.0")) is None


def test_queries_are_derived_from_the_release_and_deduplicated():
    release = ProductRelease(
        "product-a",
        "1.0.0",
        frozenset(
            {
                Purl.parse("pkg:npm/lodash@4.17.20"),
                Purl.parse("pkg:pypi/django@4.2.1"),
                Purl.parse("pkg:conan/odd@1.0"),
            }
        ),
    )
    queries = queries_from_release(release)
    assert queries == (
        {"package": {"ecosystem": "PyPI", "name": "django"}, "version": "4.2.1"},
        {"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.20"},
    )


def test_snapshot_documents_round_trip_through_osv_parsing():
    original = parse_osv(LODASH)
    snapshot = AdvisorySnapshot.from_documents("osv", "t", [LODASH])
    documents = snapshot_to_osv_documents(snapshot)
    assert len(documents) == 1
    assert parse_osv(documents[0]) == original


def test_cache_reuses_only_within_its_age(tmp_path):
    snapshot = AdvisorySnapshot.from_documents("osv", "2026-12-10T00:00:00Z", [LODASH])
    path = tmp_path / "cache.json"
    save_snapshot(snapshot, path)
    assert load_cached_snapshot(path, 3600, "2026-12-10T00:30:00Z") == snapshot
    assert load_cached_snapshot(path, 600, "2026-12-10T00:30:00Z") is None
    path.write_text("{not json")
    with pytest.raises(FeedError):
        load_cached_snapshot(path, 3600, "2026-12-10T00:30:00Z")


def test_cli_fetch_osv_queries_then_reuses_the_cache(tmp_path):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            requests.append(body)
            payload = json.dumps({"vulns": [LODASH]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        sbom = tmp_path / "sbom.json"
        sbom.write_text(json.dumps(SBOM))
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/v1/query"
        cache = tmp_path / "cache.json"
        out = tmp_path / "advisories.json"

        def fetch(now, max_age="86400"):
            return subprocess.run(
                [
                    sys.executable, "-m", "impact_rie.cli", "fetch-osv",
                    "--sbom", str(sbom),
                    "--endpoint", endpoint,
                    "--cache", str(cache),
                    "--max-age-seconds", max_age,
                    "--now", now,
                    "--out", str(out),
                ],
                capture_output=True,
                text=True,
                timeout=120,
            )

        first = fetch("2026-12-10T00:00:00Z")
        assert first.returncode == 0, first.stderr
        assert len(requests) == 4  # four components with a mapped ecosystem
        assert "cache=written" in first.stdout
        documents = json.loads(out.read_text())
        assert documents["vulns"][0]["id"] == "GHSA-35jh-r3h4-6jhm"

        second = fetch("2026-12-10T00:10:00Z")
        assert second.returncode == 0, second.stderr
        assert len(requests) == 4  # served from the cache
        assert "cache=reused" in second.stdout

        third = fetch("2026-12-11T00:00:00Z", max_age="60")
        assert third.returncode == 0, third.stderr
        assert len(requests) == 8  # expired, refetched
    finally:
        server.shutdown()
        server.server_close()
