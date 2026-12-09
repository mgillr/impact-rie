"""Durable always-on revalidation over successive advisory snapshots.

Each new snapshot is resolved through the release index to a candidate cone.
The proven revalidation path is then run, and the service refuses to store a
receipt if the index missed any revalidated release.
"""

from __future__ import annotations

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


class WatchError(ValidationError):
    """The watch service cannot guarantee its indexed cone."""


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


@dataclass(frozen=True)
class WatchReceipt:
    snapshot_digest: str
    issued_at: str
    changed_advisories: tuple[str, ...]
    revalidated_releases: tuple[str, ...]
    reused_releases: tuple[str, ...]
    indexed_candidates: tuple[str, ...]
    report_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "changed_advisories": list(self.changed_advisories),
            "indexed_candidates": list(self.indexed_candidates),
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
    """A durable, deduplicating receipt history keyed by snapshot digest."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(
            str(self.path), check_same_thread=False, isolation_level=None
        )
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA synchronous=FULL")
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS receipts (
                snapshot_digest TEXT PRIMARY KEY,
                issued_at       TEXT NOT NULL,
                payload         TEXT NOT NULL
            )
            """
        )

    def append(self, receipt: WatchReceipt) -> bool:
        with self._lock:
            cursor = self._connection.execute(
                "INSERT OR IGNORE INTO receipts (snapshot_digest, issued_at, payload) VALUES (?, ?, ?)",
                (
                    receipt.snapshot_digest,
                    receipt.issued_at,
                    canonical_json(receipt.to_dict()),
                ),
            )
            return cursor.rowcount == 1

    def receipts(self) -> tuple[WatchReceipt, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT payload FROM receipts ORDER BY rowid"
            ).fetchall()
        return tuple(WatchReceipt.from_dict(_loads(payload)) for (payload,) in rows)

    def close(self) -> None:
        with self._lock:
            self._connection.close()


def _loads(payload: str) -> Any:
    import json

    return json.loads(payload)


class WatchService:
    """Observe snapshots continuously and retain one receipt per new snapshot."""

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
        self._snapshot: AdvisorySnapshot | None = None
        self._report: ImpactReport | None = None

    @property
    def report(self) -> ImpactReport | None:
        return self._report

    @property
    def report_digest(self) -> str | None:
        return report_digest(self._report) if self._report is not None else None

    def observe(
        self, snapshot: AdvisorySnapshot, issued_at: str
    ) -> WatchReceipt | None:
        """Process one snapshot; return None when it is unchanged."""

        if not isinstance(snapshot, AdvisorySnapshot):
            raise WatchError("expected an AdvisorySnapshot")
        if snapshot.source != WATCH_SOURCE:
            raise WatchError(f"the watch service accepts {WATCH_SOURCE!r} snapshots")
        if not isinstance(issued_at, str) or not issued_at:
            raise WatchError("issued_at must be a non-empty string")
        if self._snapshot is not None and snapshot.digest == self._snapshot.digest:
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
            if not set(result.revalidated_releases) <= indexed_set:
                raise WatchError("the release index missed the revalidated cone")
            report = result.report
            revalidated = result.revalidated_releases
            reused = result.reused_releases
            indexed = tuple(sorted(indexed_set))

        receipt = WatchReceipt(
            snapshot.digest,
            issued_at,
            changed,
            revalidated,
            reused,
            indexed,
            report_digest(report),
        )
        self.store.append(receipt)
        self._snapshot = snapshot
        self._report = report
        return receipt
