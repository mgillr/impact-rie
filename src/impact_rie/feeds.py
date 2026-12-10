# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""OSV feed snapshots and cross-source identity resolution.

A snapshot is immutable evidence with a committed digest. Merging two
observations resolves each advisory by the later observation time, and equal
times with different content are refused rather than silently chosen.
Transport is injected so network behavior is testable without a live call.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from .advisory import AdvisoryError, parse_osv
from .model import (
    Advisory,
    ProductRelease,
    Purl,
    ValidationError,
    commitment,
)

OSV_QUERY_ENDPOINT = "https://api.osv.dev/v1/query"


class FeedError(ValidationError):
    """A feed response, snapshot or identity map violates the contract."""


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FeedError(f"{field} must be a non-empty string")
    return value


def _canonical_advisories(documents: Iterable[Any]) -> tuple[Advisory, ...]:
    by_id: dict[str, Advisory] = {}
    for document in documents:
        try:
            advisory = parse_osv(document)
        except AdvisoryError as error:
            raise FeedError(f"invalid OSV record: {error}") from error
        existing = by_id.get(advisory.advisory_id)
        if existing is not None and existing != advisory:
            raise FeedError(f"conflicting records for advisory {advisory.advisory_id}")
        by_id[advisory.advisory_id] = advisory
    return tuple(by_id[key] for key in sorted(by_id))


@dataclass(frozen=True)
class AdvisorySnapshot:
    """One immutable observation of an advisory source."""

    source: str
    fetched_at: str
    advisories: tuple[Advisory, ...]

    def __post_init__(self) -> None:
        _text(self.source, "snapshot source")
        _text(self.fetched_at, "snapshot fetched_at")
        if any(not isinstance(item, Advisory) for item in self.advisories):
            raise FeedError("snapshot advisories must be Advisory records")

    @classmethod
    def from_documents(
        cls, source: str, fetched_at: str, documents: Iterable[Any]
    ) -> "AdvisorySnapshot":
        return cls(source, fetched_at, _canonical_advisories(documents))

    @property
    def digest(self) -> str:
        return commitment(
            {
                "advisories": [item.to_dict() for item in self.advisories],
                "fetched_at": self.fetched_at,
                "source": self.source,
            }
        )

    def by_id(self, advisory_id: str) -> Advisory | None:
        for advisory in self.advisories:
            if advisory.advisory_id == advisory_id:
                return advisory
        return None

    def merge(self, other: "AdvisorySnapshot") -> "AdvisorySnapshot":
        """Resolve each ID by the later observation; refuse ambiguous ties."""

        if not isinstance(other, AdvisorySnapshot):
            raise FeedError("can only merge another AdvisorySnapshot")
        if self.source != other.source:
            raise FeedError("cannot merge snapshots from different sources")
        fetched_at = max(self.fetched_at, other.fetched_at)
        mine = {item.advisory_id: item for item in self.advisories}
        theirs = {item.advisory_id: item for item in other.advisories}
        merged = []
        for advisory_id in sorted(set(mine) | set(theirs)):
            left, right = mine.get(advisory_id), theirs.get(advisory_id)
            if left is None or right is None:
                merged.append(left or right)
                continue
            if left == right:
                merged.append(left)
                continue
            if self.fetched_at == other.fetched_at:
                raise FeedError(f"conflicting records at equal time for {advisory_id}")
            merged.append(left if self.fetched_at > other.fetched_at else right)
        return AdvisorySnapshot(self.source, fetched_at, tuple(merged))

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisories": [item.to_dict() for item in self.advisories],
            "fetched_at": self.fetched_at,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "AdvisorySnapshot":
        try:
            return cls(
                document["source"],
                document["fetched_at"],
                tuple(Advisory.from_dict(item) for item in document["advisories"]),
            )
        except (KeyError, TypeError) as error:
            raise FeedError(f"malformed snapshot: {error}") from error


@dataclass(frozen=True)
class AliasIndex:
    """An identifier graph over advisories; resolution is transitive."""

    _records: tuple[tuple[str, tuple[str, ...]], ...] = ()

    @classmethod
    def from_advisories(cls, advisories: Iterable[Advisory]) -> "AliasIndex":
        records: dict[str, set[str]] = {}
        for advisory in advisories:
            if not isinstance(advisory, Advisory):
                raise FeedError("alias index needs Advisory records")
            records.setdefault(advisory.advisory_id, set()).update(
                identifier.upper() for identifier in advisory.identifiers
            )
        return cls(
            tuple(
                (advisory_id, tuple(sorted(identifiers)))
                for advisory_id, identifiers in sorted(records.items())
            )
        )

    def merge(self, other: "AliasIndex") -> "AliasIndex":
        if not isinstance(other, AliasIndex):
            raise FeedError("can only merge another AliasIndex")
        records: dict[str, set[str]] = {
            advisory_id: set(identifiers) for advisory_id, identifiers in self._records
        }
        for advisory_id, identifiers in other._records:
            records.setdefault(advisory_id, set()).update(identifiers)
        return AliasIndex(
            tuple(
                (advisory_id, tuple(sorted(identifiers)))
                for advisory_id, identifiers in sorted(records.items())
            )
        )

    def _edges(self) -> dict[str, set[str]]:
        edges: dict[str, set[str]] = {}
        for advisory_id, identifiers in self._records:
            for identifier in identifiers:
                edges.setdefault(identifier, set()).add(advisory_id)
        return edges

    def _identifiers_of(self, advisory_id: str) -> tuple[str, ...]:
        for existing, identifiers in self._records:
            if existing == advisory_id:
                return identifiers
        return (advisory_id,)

    def resolve(self, identifier: str) -> tuple[str, ...]:
        """Every advisory reachable from an identifier, sorted."""

        if not isinstance(identifier, str) or not identifier.strip():
            raise FeedError("identifier must be a non-empty string")
        edges = self._edges()
        pending = [identifier.upper()]
        seen_identifiers: set[str] = set()
        found: set[str] = set()
        while pending:
            current = pending.pop()
            if current in seen_identifiers:
                continue
            seen_identifiers.add(current)
            for advisory_id in edges.get(current, ()):
                if advisory_id in found:
                    continue
                found.add(advisory_id)
                pending.extend(self._identifiers_of(advisory_id))
        return tuple(sorted(found))


def osv_package_name(purl: Purl) -> str | None:
    """The package name OSV uses for a purl's ecosystem, or None if unmapped."""

    if not isinstance(purl, Purl):
        raise FeedError("expected a Purl")
    ecosystem = purl.ecosystem
    if ecosystem is None:
        return None
    if ecosystem == "Maven":
        return f"{purl.namespace}:{purl.name}" if purl.namespace else purl.name
    if ecosystem in {"npm", "Go"} and purl.namespace:
        return f"{purl.namespace}/{purl.name}"
    return purl.name


def queries_from_release(release: ProductRelease) -> tuple[dict[str, Any], ...]:
    """Canonical, deduplicated OSV query objects for one release's components."""

    if not isinstance(release, ProductRelease):
        raise FeedError("expected a ProductRelease")
    found: set[tuple[str, str, str]] = set()
    for component in release.components:
        name = osv_package_name(component)
        if name is None:
            continue
        found.add((component.ecosystem, name, component.version))
    return tuple(
        {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
        for ecosystem, name, version in sorted(found)
    )


def _advisory_to_osv(advisory: Advisory) -> dict[str, Any]:
    affected = []
    for item in advisory.affected:
        ranges = []
        for version_range in item.ranges:
            events: list[dict[str, str]] = [
                {"introduced": version_range.introduced or "0"}
            ]
            if version_range.fixed is not None:
                events.append({"fixed": version_range.fixed})
            elif version_range.last_affected is not None:
                events.append({"last_affected": version_range.last_affected})
            ranges.append({"type": "ECOSYSTEM", "events": events})
        affected.append(
            {
                "package": {"ecosystem": item.ecosystem, "name": item.name},
                "ranges": ranges,
                "versions": sorted(item.versions),
            }
        )
    document: dict[str, Any] = {
        "affected": affected,
        "aliases": list(advisory.aliases),
        "id": advisory.advisory_id,
        "summary": advisory.summary,
    }
    if advisory.severity:
        document["severity"] = [
            {"score": value, "type": "UNKNOWN"} for value in advisory.severity
        ]
    if advisory.withdrawn:
        document["withdrawn"] = "withdrawn"
    return document


def snapshot_to_osv_documents(snapshot: AdvisorySnapshot) -> list[dict[str, Any]]:
    """Re-emit supported OSV fields so the output feeds ``scan --advisories``."""

    if not isinstance(snapshot, AdvisorySnapshot):
        raise FeedError("expected an AdvisorySnapshot")
    return [_advisory_to_osv(advisory) for advisory in snapshot.advisories]


def save_snapshot(snapshot: AdvisorySnapshot, path: str | Path) -> None:
    if not isinstance(snapshot, AdvisorySnapshot):
        raise FeedError("expected an AdvisorySnapshot")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(snapshot.to_dict(), sort_keys=True, separators=(",", ":")) + "\n",
        encoding="ascii",
    )


def _instant(text: str) -> datetime:
    normalised = text.strip()
    if normalised[-1:].lower() == "z":
        normalised = normalised[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalised)
    except ValueError as error:
        raise FeedError(f"invalid timestamp: {text!r}") from error
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def load_cached_snapshot(
    path: str | Path, max_age_seconds: int, now: str
) -> AdvisorySnapshot | None:
    """Return a cached snapshot only while it is within its age bound."""

    if max_age_seconds < 0:
        raise FeedError("max_age_seconds must be non-negative")
    target = Path(path)
    try:
        document = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise FeedError(f"cannot read snapshot cache {path}: {error}") from error
    snapshot = AdvisorySnapshot.from_dict(document)
    age = (_instant(now) - _instant(snapshot.fetched_at)).total_seconds()
    return snapshot if age <= max_age_seconds else None


def fetch_osv_snapshot(
    queries: Iterable[Mapping[str, Any]],
    fetched_at: str,
    *,
    opener: Callable[..., Any] | None = None,
    endpoint: str = OSV_QUERY_ENDPOINT,
    timeout: float = 30.0,
    page_limit: int = 20,
    max_response_bytes: int = 16 * 1024 * 1024,
) -> AdvisorySnapshot:
    """Query OSV through an injected transport and commit the result.

    Every ``next_page_token`` is followed; exceeding ``page_limit`` or
    ``max_response_bytes`` is an error rather than an incomplete snapshot.
    The default opener is ``urllib.request.urlopen``; tests supply a fake.
    """

    if page_limit < 1 or max_response_bytes < 1:
        raise FeedError("page_limit and max_response_bytes must be positive")
    open_transport = opener or urllib.request.urlopen
    documents: list[Any] = []
    for query in queries:
        if not isinstance(query, Mapping):
            raise FeedError("each OSV query must be an object")
        page_token: str | None = None
        pages = 0
        while True:
            pages += 1
            if pages > page_limit:
                raise FeedError(f"OSV response needs more than {page_limit} pages")
            body = dict(query)
            if page_token is not None:
                body["page_token"] = page_token
            outbound = urllib.request.Request(
                endpoint,
                data=json.dumps(body, sort_keys=True).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with open_transport(outbound, timeout=timeout) as response:
                    raw = response.read(max_response_bytes + 1)
            except FeedError:
                raise
            except (OSError, ValueError) as error:
                raise FeedError(f"OSV query failed: {error}") from error
            if len(raw) > max_response_bytes:
                raise FeedError(
                    f"OSV response exceeds the size limit of {max_response_bytes} bytes"
                )
            try:
                payload = json.loads(raw)
            except ValueError as error:
                raise FeedError(f"OSV response is not JSON: {error}") from error
            if not isinstance(payload, Mapping) or set(payload) - {"vulns", "next_page_token"}:
                raise FeedError("malformed OSV API response")
            vulns = payload.get("vulns", [])
            if not isinstance(vulns, list):
                raise FeedError("malformed OSV API response: vulns must be a list")
            documents.extend(vulns)
            token = payload.get("next_page_token")
            if token is None:
                break
            if not isinstance(token, str) or not token:
                raise FeedError("malformed OSV page token")
            page_token = token
    return AdvisorySnapshot.from_documents("osv", fetched_at, documents)
