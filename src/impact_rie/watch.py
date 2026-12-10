# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Durable always-on revalidation over successive advisory snapshots.

Receipts are keyed by (inventory, advisory content), so a restart cannot
duplicate history and two inventories cannot collide. The service reloads its
latest baseline, resolves each change through the release index and refuses to
store a receipt if the index missed any revalidated release.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import sqlite3
import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from .engine import ImpactReport, impact, revalidate
from .feeds import AdvisorySnapshot
from .index import ReleaseIndex
from .model import (
    ProductRelease,
    ValidationError,
    VexStatement,
    canonical_json,
    commitment,
)

WATCH_SOURCE = "osv"
STORE_VERSION = 1


class WatchError(ValidationError):
    """The watch service cannot guarantee its indexed cone or durable state."""


def report_digest(report: ImpactReport) -> str:
    return commitment(
        {
            "advisory_digests": [list(item) for item in report.advisory_digests],
            "findings": [asdict(finding) for finding in report.findings],
            "policy_version": report.policy_version,
            "releases": [list(item) for item in report.releases],
            "unmatched_vex": list(report.unmatched_vex),
            "vex_digest": report.vex_digest,
        }
    )


def content_digest(snapshot: AdvisorySnapshot) -> str:
    """Advisory content only: fetched_at is observation metadata."""

    return commitment(
        {
            "advisories": [advisory.to_dict() for advisory in snapshot.advisories],
            "source": snapshot.source,
        }
    )


def inventory_digest(releases: Iterable[ProductRelease]) -> str:
    return commitment([release.to_dict() for release in releases])


@dataclass(frozen=True)
class WatchReceipt:
    inventory_digest: str
    content_digest: str
    snapshot_digest: str
    issued_at: str
    changed_advisories: tuple[str, ...]
    revalidated_releases: tuple[str, ...]
    reused_releases: tuple[str, ...]
    indexed_candidates: tuple[str, ...]
    report_digest: str

    def identifier(self) -> str:
        return hashlib.sha256(
            f"{self.inventory_digest}\n{self.content_digest}".encode("ascii")
        ).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "changed_advisories": list(self.changed_advisories),
            "content_digest": self.content_digest,
            "indexed_candidates": list(self.indexed_candidates),
            "inventory_digest": self.inventory_digest,
            "issued_at": self.issued_at,
            "report_digest": self.report_digest,
            "reused_releases": list(self.reused_releases),
            "revalidated_releases": list(self.revalidated_releases),
            "snapshot_digest": self.snapshot_digest,
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "WatchReceipt":
        try:
            return cls(
                document["inventory_digest"],
                document["content_digest"],
                document["snapshot_digest"],
                document["issued_at"],
                tuple(document["changed_advisories"]),
                tuple(document["revalidated_releases"]),
                tuple(document["reused_releases"]),
                tuple(document["indexed_candidates"]),
                document["report_digest"],
            )
        except (KeyError, TypeError) as error:
            raise WatchError(f"malformed watch receipt: {error}") from error

    def digest(self) -> str:
        return commitment(self.to_dict())


class WatchStore:
    """A durable receipt history with one exclusive writer per database file."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._memory = str(self.path) == ":memory:"
        if not self._memory:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._lock_file = None
        if not self._memory:
            lock_path = self.path.with_name(self.path.name + ".lock")
            self._lock_file = open(lock_path, "a+")
            try:
                fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                self._lock_file.close()
                self._lock_file = None
                raise WatchError(f"store is locked by another writer: {lock_path}") from error
        self._connection = sqlite3.connect(
            str(self.path), check_same_thread=False, isolation_level=None
        )
        self._connection.execute("PRAGMA busy_timeout=5000")
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA synchronous=FULL")
        self._migrate()

    def _migrate(self) -> None:
        version = self._connection.execute("PRAGMA user_version").fetchone()[0]
        if version >= STORE_VERSION:
            return
        tables = {
            row[0]
            for row in self._connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        legacy = False
        if "receipts" in tables:
            columns = {
                row[1] for row in self._connection.execute("PRAGMA table_info(receipts)")
            }
            if "receipt_id" not in columns:
                self._connection.execute("ALTER TABLE receipts RENAME TO receipts_v0")
                legacy = True
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS receipts (
                receipt_id       TEXT PRIMARY KEY,
                inventory_digest TEXT NOT NULL,
                content_digest   TEXT NOT NULL,
                snapshot_digest  TEXT NOT NULL,
                issued_at        TEXT NOT NULL,
                payload          TEXT NOT NULL,
                UNIQUE (inventory_digest, content_digest)
            )
            """
        )
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS snapshots (
                inventory_digest TEXT PRIMARY KEY,
                content_digest   TEXT NOT NULL,
                payload          TEXT NOT NULL
            )
            """
        )
        if legacy:
            rows = self._connection.execute(
                "SELECT snapshot_digest, issued_at, payload FROM receipts_v0"
            ).fetchall()
            for snapshot_digest, issued_at, payload in rows:
                identifier = hashlib.sha256(
                    f"legacy\n{snapshot_digest}".encode("ascii")
                ).hexdigest()
                self._connection.execute(
                    "INSERT OR IGNORE INTO receipts VALUES (?, 'legacy', ?, ?, ?, ?)",
                    (identifier, snapshot_digest, snapshot_digest, issued_at, payload),
                )
            self._connection.execute("DROP TABLE receipts_v0")
        self._connection.execute(f"PRAGMA user_version={STORE_VERSION}")

    def append(self, receipt: WatchReceipt) -> bool:
        if not isinstance(receipt, WatchReceipt):
            raise WatchError("only WatchReceipt records are stored")
        with self._lock:
            try:
                cursor = self._connection.execute(
                    "INSERT OR IGNORE INTO receipts VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        receipt.identifier(),
                        receipt.inventory_digest,
                        receipt.content_digest,
                        receipt.snapshot_digest,
                        receipt.issued_at,
                        canonical_json(receipt.to_dict()),
                    ),
                )
            except sqlite3.IntegrityError as error:
                raise WatchError(
                    "conflicting receipt for the same inventory and content"
                ) from error
            if cursor.rowcount == 1:
                return True
            stored = self._connection.execute(
                "SELECT payload FROM receipts WHERE receipt_id = ?", (receipt.identifier(),)
            ).fetchone()
            if stored is None or WatchReceipt.from_dict(json.loads(stored[0])) != receipt:
                raise WatchError("conflicting receipt for the same inventory and content")
            return False

    def receipts(
        self, inventory_digest: str | None = None, limit: int | None = None
    ) -> tuple[WatchReceipt, ...]:
        query = "SELECT payload FROM receipts"
        parameters: list[Any] = []
        if inventory_digest is not None:
            query += " WHERE inventory_digest = ?"
            parameters.append(inventory_digest)
        query += " ORDER BY rowid"
        if limit is not None:
            if limit < 0:
                raise WatchError("limit must be non-negative")
            query += " LIMIT ?"
            parameters.append(limit)
        with self._lock:
            rows = self._connection.execute(query, parameters).fetchall()
        return tuple(WatchReceipt.from_dict(json.loads(payload)) for (payload,) in rows)

    def latest(self, inventory_digest: str) -> WatchReceipt | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT payload FROM receipts WHERE inventory_digest = ? ORDER BY rowid DESC LIMIT 1",
                (inventory_digest,),
            ).fetchone()
        return WatchReceipt.from_dict(json.loads(row[0])) if row else None

    def save_snapshot(self, snapshot: AdvisorySnapshot, inventory: str) -> None:
        if not isinstance(snapshot, AdvisorySnapshot):
            raise WatchError("expected an AdvisorySnapshot")
        with self._lock:
            self._connection.execute(
                "INSERT OR REPLACE INTO snapshots VALUES (?, ?, ?)",
                (inventory, content_digest(snapshot), canonical_json(snapshot.to_dict())),
            )

    def latest_snapshot(self, inventory_digest: str) -> AdvisorySnapshot | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT payload FROM snapshots WHERE inventory_digest = ?",
                (inventory_digest,),
            ).fetchone()
        return AdvisorySnapshot.from_dict(json.loads(row[0])) if row else None

    def inventories(self) -> tuple[str, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT DISTINCT inventory_digest FROM receipts ORDER BY inventory_digest"
            ).fetchall()
        return tuple(row[0] for row in rows)

    def prune(self, keep_latest: int) -> int:
        """Keep the newest N receipts per inventory; return rows removed."""

        if not isinstance(keep_latest, int) or keep_latest < 0:
            raise WatchError("keep_latest must be a non-negative integer")
        removed = 0
        with self._lock:
            for inventory in {
                row[0]
                for row in self._connection.execute(
                    "SELECT DISTINCT inventory_digest FROM receipts"
                )
            }:
                rows = self._connection.execute(
                    "SELECT receipt_id FROM receipts WHERE inventory_digest = ? ORDER BY rowid DESC",
                    (inventory,),
                ).fetchall()
                doomed = [row[0] for row in rows[keep_latest:]]
                for receipt_id in doomed:
                    self._connection.execute(
                        "DELETE FROM receipts WHERE receipt_id = ?", (receipt_id,)
                    )
                    removed += 1
        return removed

    def close(self) -> None:
        with self._lock:
            self._connection.close()
        if self._lock_file is not None:
            fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
            self._lock_file.close()
            self._lock_file = None


class WatchService:
    """Observe snapshots continuously and retain one receipt per new content."""

    def __init__(
        self,
        releases: Iterable[ProductRelease],
        vex_statements: Iterable[VexStatement],
        store: WatchStore,
    ) -> None:
        ordered = tuple(sorted(releases, key=lambda item: item.key))
        if not ordered:
            raise WatchError("the watch service needs at least one release")
        if not isinstance(store, WatchStore):
            raise WatchError("store must be a WatchStore")
        if len({release.key for release in ordered}) != len(ordered):
            raise WatchError("duplicate release key")
        self.releases = ordered
        self.vex = tuple(sorted(vex_statements, key=lambda item: item.statement_id))
        self.store = store
        self.index = ReleaseIndex.from_releases(ordered)
        self.inventory_digest = inventory_digest(ordered)
        self._snapshot = store.latest_snapshot(self.inventory_digest)
        self._content_digest = (
            content_digest(self._snapshot) if self._snapshot is not None else None
        )
        self._report: ImpactReport | None = (
            impact(self.releases, self._snapshot.advisories, self.vex)
            if self._snapshot is not None
            else None
        )
        self.solve_count = 0

    @property
    def snapshot(self) -> AdvisorySnapshot | None:
        return self._snapshot

    @property
    def last_snapshot_digest(self) -> str | None:
        return self._snapshot.digest if self._snapshot is not None else None

    @property
    def report(self) -> ImpactReport | None:
        return self._report

    @property
    def report_digest(self) -> str | None:
        return report_digest(self._report) if self._report is not None else None

    def observe(self, snapshot: AdvisorySnapshot, issued_at: str) -> WatchReceipt | None:
        """Process one snapshot; return None when its content is unchanged."""

        if not isinstance(snapshot, AdvisorySnapshot):
            raise WatchError("expected an AdvisorySnapshot")
        if snapshot.source != WATCH_SOURCE:
            raise WatchError(f"the watch service accepts {WATCH_SOURCE!r} snapshots")
        if not isinstance(issued_at, str) or not issued_at:
            raise WatchError("issued_at must be a non-empty string")
        content = content_digest(snapshot)
        if content == self._content_digest:
            return None

        old = {
            advisory.advisory_id: advisory
            for advisory in (self._snapshot.advisories if self._snapshot else ())
        }
        new = {advisory.advisory_id: advisory for advisory in snapshot.advisories}
        changed = tuple(
            sorted(
                advisory_id
                for advisory_id in set(old) | set(new)
                if old.get(advisory_id) != new.get(advisory_id)
            )
        )
        changed_records = tuple(old.get(item) or new[item] for item in changed)

        if self._report is None:
            report = impact(self.releases, snapshot.advisories, self.vex)
            self.solve_count += 1
            revalidated = tuple(release.key for release in self.releases)
            reused: tuple[str, ...] = ()
            indexed = revalidated
        else:
            previous_cone = {
                finding.release_key
                for finding in self._report.findings
                if finding.advisory_id in changed
            }
            indexed_set = set(previous_cone)
            for advisory in changed_records:
                indexed_set.update(self.index.cone_for_advisory(advisory))
            result = revalidate(
                self._report, self.releases, snapshot.advisories, self.vex
            )
            self.solve_count += 1
            if not set(result.revalidated_releases) <= indexed_set:
                raise WatchError("the release index missed the revalidated cone")
            report = result.report
            revalidated = result.revalidated_releases
            reused = result.reused_releases
            indexed = tuple(sorted(indexed_set))

        receipt = WatchReceipt(
            self.inventory_digest,
            content,
            snapshot.digest,
            issued_at,
            changed,
            revalidated,
            reused,
            indexed,
            report_digest(report),
        )
        self.store.append(receipt)
        self.store.save_snapshot(snapshot, self.inventory_digest)
        self._snapshot = snapshot
        self._content_digest = content
        self._report = report
        return receipt
