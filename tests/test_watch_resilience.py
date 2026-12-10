# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from impact_rie.daemon import PollDaemon
from impact_rie.feeds import FeedError
from impact_rie.model import ProductRelease, Purl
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
RELEASES = [ProductRelease("product-a", "1.0.0", frozenset({Purl.parse("pkg:npm/lodash@4.17.20")}))]
OTHER_RELEASES = [ProductRelease("product-b", "2.0.0", frozenset({Purl.parse("pkg:npm/lodash@4.17.19")}))]
QUERY = {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.20"}


def snapshot(documents, fetched_at):
    from impact_rie.feeds import AdvisorySnapshot

    return AdvisorySnapshot.from_documents("osv", fetched_at, documents)


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def opener(documents):
    return lambda request, timeout: Response(json.dumps(documents).encode())


def clock():
    values = iter(f"2026-12-10T00:00:{i:02d}Z" for i in range(50))
    return lambda: next(values)


def test_store_keys_by_inventory_and_content_and_persists_the_snapshot(tmp_path):
    store = WatchStore(tmp_path / "watch.sqlite3")
    service = WatchService(RELEASES, (), store)
    first = service.observe(snapshot([LODASH], "t0"), "t0")
    assert first.inventory_digest == service.inventory_digest
    assert first.content_digest

    # A new fetched_at with identical content is the same evidence.
    assert service.observe(snapshot([LODASH], "t9"), "t9") is None
    store.close()

    reopened = WatchStore(tmp_path / "watch.sqlite3")
    try:
        assert reopened.latest(service.inventory_digest) == first
        assert reopened.latest_snapshot(service.inventory_digest).advisories
        assert reopened.receipts(service.inventory_digest) == (first,)
    finally:
        reopened.close()


def test_restart_with_unchanged_feed_writes_no_duplicate(tmp_path):
    path = tmp_path / "watch.sqlite3"
    store = WatchStore(path)
    first_service = WatchService(RELEASES, (), store)
    first = first_service.observe(snapshot([LODASH], "t0"), "t0")
    store.close()

    reopened = WatchStore(path)
    try:
        restarted = WatchService(RELEASES, (), reopened)
        assert restarted.observe(snapshot([LODASH], "t1"), "t1") is None
        assert reopened.receipts(restarted.inventory_digest) == (first,)
    finally:
        reopened.close()


def test_two_inventories_coexist_without_colliding(tmp_path):
    store = WatchStore(tmp_path / "watch.sqlite3")
    one = WatchService(RELEASES, (), store)
    two = WatchService(OTHER_RELEASES, (), store)
    receipt_one = one.observe(snapshot([LODASH], "t0"), "t0")
    receipt_two = two.observe(snapshot([LODASH], "t0"), "t0")
    assert receipt_one != receipt_two
    assert len(store.receipts(one.inventory_digest)) == 1
    assert len(store.receipts(two.inventory_digest)) == 1
    assert len(store.receipts()) == 2
    store.close()


def test_store_lock_refuses_a_second_writer(tmp_path):
    first = WatchStore(tmp_path / "watch.sqlite3")
    with pytest.raises(WatchError, match="locked"):
        WatchStore(tmp_path / "watch.sqlite3")
    first.close()
    reopened = WatchStore(tmp_path / "watch.sqlite3")
    reopened.close()


def test_retention_prunes_old_receipts(tmp_path):
    store = WatchStore(tmp_path / "watch.sqlite3")
    service = WatchService(RELEASES, (), store)
    service.observe(snapshot([LODASH], "t0"), "t0")
    withdrawn = {**LODASH, "withdrawn": "t2"}
    service.observe(snapshot([withdrawn], "t2"), "t2")
    assert len(store.receipts()) == 2
    assert store.prune(keep_latest=1) == 1
    assert len(store.receipts()) == 1
    assert store.latest(service.inventory_digest).snapshot_digest == service.last_snapshot_digest
    store.close()


def test_daemon_survives_transient_errors_and_logs(tmp_path):
    watch = WatchService(RELEASES, (), WatchStore(tmp_path / "watch.sqlite3"))
    attempts = {"n": 0}

    def flaky(request, timeout):
        attempts["n"] += 1
        if attempts["n"] <= 2:
            raise OSError("network down")
        return Response(json.dumps({"vulns": [LODASH]}).encode())

    slept = []
    daemon = PollDaemon(watch, [QUERY], clock(), opener=flaky, interval=0.0, sleep=slept.append)
    receipts = daemon.run(max_cycles=3)
    assert len(receipts) == 1
    assert [entry["outcome"] for entry in daemon.log] == ["error", "error", "ok"]
    assert slept == [1.0, 2.0]
    assert daemon.failures == 0
    assert daemon.last_success_at


def test_daemon_gives_up_after_bounded_failures(tmp_path):
    watch = WatchService(RELEASES, (), WatchStore(tmp_path / "watch.sqlite3"))

    def broken(request, timeout):
        raise OSError("down")

    daemon = PollDaemon(watch, [QUERY], clock(), opener=broken, interval=0.0, sleep=lambda _: None, max_failures=2)
    with pytest.raises(FeedError):
        daemon.run(max_cycles=10)
    assert daemon.failures == 3


def test_cli_receipts_status(tmp_path):
    store = WatchStore(tmp_path / "watch.sqlite3")
    service = WatchService(RELEASES, (), store)
    service.observe(snapshot([LODASH], "t0"), "t0")
    store.close()
    result = subprocess.run(
        [sys.executable, "-m", "impact_rie.cli", "receipts", "--store", str(tmp_path / "watch.sqlite3")],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "receipts=1" in result.stdout
    assert "inventories=1" in result.stdout
