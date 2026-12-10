# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import io
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from impact_rie.daemon import PollDaemon
from impact_rie.feeds import FeedError
from impact_rie.model import ProductRelease, Purl
from impact_rie.watch import WatchService, WatchStore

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
RELEASES = [ProductRelease("product-a", "1.0.0", frozenset({Purl.parse("pkg:npm/lodash@4.17.20")}))]
QUERY = {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.20"}


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def opener_sequence(documents):
    calls = {"n": 0}

    def opener(request, timeout):
        index = min(calls["n"], len(documents) - 1)
        calls["n"] += 1
        return Response(json.dumps(documents[index]).encode())

    return opener, calls


def clock_sequence():
    values = iter(f"2026-12-10T00:00:{i:02d}Z" for i in range(20))
    return lambda: next(values)


def service(tmp_path):
    return WatchService(RELEASES, (), WatchStore(tmp_path / "watch.sqlite3"))


def test_bounded_loop_polls_and_deduplicates(tmp_path):
    watch = service(tmp_path)
    opener, calls = opener_sequence([{"vulns": [LODASH]}])
    daemon = PollDaemon(watch, [QUERY], clock_sequence(), opener=opener, interval=0.0)
    receipts = daemon.run(max_cycles=3)
    assert calls["n"] == 3
    assert daemon.cycles == 3
    assert len(receipts) == 1  # the same snapshot is observed three times
    assert len(watch.store.receipts()) == 1


def test_changed_snapshot_produces_a_new_receipt(tmp_path):
    watch = service(tmp_path)
    withdrawn = {**LODASH, "withdrawn": "2026-12-10T00:00:00Z"}
    opener, _ = opener_sequence([{"vulns": [LODASH]}, {"vulns": [withdrawn]}])
    daemon = PollDaemon(watch, [QUERY], clock_sequence(), opener=opener, interval=0.0)
    receipts = daemon.run(max_cycles=2)
    assert len(receipts) == 2
    assert receipts[1].changed_advisories == ("GHSA-35jh-r3h4-6jhm",)


def test_stop_is_honoured_and_errors_propagate(tmp_path):
    watch = service(tmp_path)
    opener, calls = opener_sequence([{"vulns": [LODASH]}])
    daemon = PollDaemon(watch, [QUERY], clock_sequence(), opener=opener, interval=0.0)
    daemon.stop()
    assert daemon.run(max_cycles=5) == ()
    assert calls["n"] == 0

    def broken(request, timeout):
        return Response(b'{"unexpected": true}')

    failing = PollDaemon(watch, [QUERY], clock_sequence(), opener=broken, interval=0.0)
    with pytest.raises(FeedError):
        failing.run(max_cycles=1)
    assert watch.store.receipts() == ()


def test_cli_watch_against_a_local_osv_endpoint(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            body = json.dumps({"vulns": [LODASH]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        sbom = tmp_path / "sbom.json"
        sbom.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "metadata": {"component": {"name": "product-a", "version": "1.0.0"}},
                    "components": [
                        {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"}
                    ],
                }
            )
        )
        result = subprocess.run(
            [
                sys.executable, "-m", "impact_rie.cli", "watch",
                "--sbom", str(sbom),
                "--query", json.dumps(QUERY),
                "--endpoint", f"http://127.0.0.1:{server.server_address[1]}/v1/query",
                "--store", str(tmp_path / "watch.sqlite3"),
                "--interval", "0",
                "--cycles", "2",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, result.stderr
        assert "cycles=2" in result.stdout
        assert "receipts=1" in result.stdout
    finally:
        server.shutdown()
        server.server_close()
