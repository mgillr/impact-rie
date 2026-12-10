# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Impact classification and incremental revalidation.

Matching is deliberately conservative: an exact version match is certain,
numeric dotted ranges are compared exactly, and anything else is `unknown`
rather than guessed. `revalidate` recomputes only the cone whose evidence
changed; tests prove its report equals a full recomputation.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Mapping, Sequence

from .advisory import WILDCARD_PRODUCT
from .model import (
    POLICY_VERSION,
    Advisory,
    AffectedPackage,
    ProductRelease,
    Purl,
    ValidationError,
    VersionRange,
    VexStatement,
    commitment,
)

AFFECTED = "affected"
UNAFFECTED = "unaffected"
UNKNOWN = "unknown"
STATUSES = (AFFECTED, UNKNOWN, UNAFFECTED)

_NUMERIC_VERSION = re.compile(r"^\d+(?:\.\d+)*$")


class EngineError(ValidationError):
    """Inputs violate the engine's determinism contract."""


def compare_versions(
    left: str, right: str, ecosystem: str | None = None
) -> int | None:
    """Compare numeric dotted versions, or return None when not defensible."""

    if ecosystem is not None and ecosystem.lower() == "go":
        left = left.removeprefix("v")
        right = right.removeprefix("v")
    if not (_NUMERIC_VERSION.fullmatch(left) and _NUMERIC_VERSION.fullmatch(right)):
        return None
    a = [int(part) for part in left.split(".")]
    b = [int(part) for part in right.split(".")]
    width = max(len(a), len(b))
    a += [0] * (width - len(a))
    b += [0] * (width - len(b))
    return (a > b) - (a < b)


def _full_name(purl: Purl) -> str:
    return f"{purl.namespace}/{purl.name}" if purl.namespace else purl.name


def _normalised_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _names_match(purl: Purl, affected: AffectedPackage) -> bool:
    name = _full_name(purl)
    ecosystem = affected.ecosystem.lower()
    if ecosystem == "pypi":
        return _normalised_pypi(name) == _normalised_pypi(affected.name)
    if ecosystem == "maven":
        # OSV names Maven packages "groupId:artifactId"; the purl splits them
        # into namespace and name.
        return f"{purl.namespace}:{purl.name}" == affected.name
    return name == affected.name


def _version_in_range(
    version: str, version_range: VersionRange, ecosystem: str
) -> bool | None:
    upper_order = None
    if version_range.fixed is not None:
        upper_order = compare_versions(
            version, version_range.fixed, ecosystem
        )
        if upper_order is not None and upper_order >= 0:
            return False
    elif version_range.last_affected is not None:
        upper_order = compare_versions(
            version, version_range.last_affected, ecosystem
        )
        if upper_order is not None and upper_order > 0:
            return False

    if version_range.introduced is not None:
        order = compare_versions(version, version_range.introduced, ecosystem)
        if order is None:
            return None
        if order < 0:
            return False
    if version_range.fixed is not None or version_range.last_affected is not None:
        return None if upper_order is None else True
    return True


_KNOWN_ECOSYSTEMS = frozenset({"pypi", "npm", "crates.io", "go", "maven", "nuget"})


def matches_affected(component: Purl, affected: AffectedPackage) -> bool | None:
    """True, False, or None when the evidence cannot decide."""

    ecosystem = component.ecosystem
    name_matches = _names_match(component, affected)
    if ecosystem is None or affected.ecosystem.lower() not in _KNOWN_ECOSYSTEMS:
        return None if name_matches else False
    if ecosystem.lower() != affected.ecosystem.lower() or not name_matches:
        return False
    if component.version in affected.versions:
        return True
    outcomes = [
        _version_in_range(component.version, item, ecosystem)
        for item in affected.ranges
    ]
    if any(outcome is True for outcome in outcomes):
        return True
    if any(outcome is None for outcome in outcomes):
        return None
    return False


@dataclass(frozen=True, order=True)
class Finding:
    release_key: str
    advisory_id: str
    status: str
    reason: str
    components: tuple[str, ...]
    vex_ids: tuple[str, ...]


def _component_outcomes(
    release: ProductRelease, advisory: Advisory
) -> tuple[tuple[Purl, bool | None], ...]:
    outcomes = []
    for component in sorted(release.components):
        results = [matches_affected(component, item) for item in advisory.affected]
        if any(result is True for result in results):
            outcomes.append((component, True))
        elif any(result is None for result in results):
            outcomes.append((component, None))
    return tuple(outcomes)


def _instant(timestamp: str) -> tuple[int, int, str]:
    """A total, deterministic order over VEX timestamps.

    Empty (0) ranks below naive (1), which ranks below timezone-aware (2);
    within a class the parsed instant decides, then the original text.
    """

    text = timestamp.strip()
    if not text:
        return (0, 0, "")
    normalised = text[:-1] + "+00:00" if text[-1:].lower() == "z" else text
    try:
        parsed = datetime.fromisoformat(normalised)
    except ValueError as error:
        raise EngineError(f"invalid VEX timestamp: {timestamp!r}") from error
    aware = parsed.tzinfo is not None
    if not aware:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return (2 if aware else 1, int(parsed.timestamp()), text)


def _vex_applies(product_id: str, release: ProductRelease) -> bool:
    if product_id in {release.product_id, release.key, WILDCARD_PRODUCT}:
        return True
    if not product_id.startswith("pkg:"):
        return False
    try:
        wanted = Purl.parse(product_id)
    except ValidationError:
        # Unversioned or malformed purl products stay explicitly unmatched.
        return False
    return wanted in release.components


def _relevant_vex(
    statements: Sequence[VexStatement], release: ProductRelease, advisory: Advisory
) -> tuple[VexStatement, ...]:
    identifiers = advisory.identifiers
    relevant = [
        statement
        for statement in statements
        if statement.vulnerability_id in identifiers
        and _vex_applies(statement.product_id, release)
    ]
    return tuple(
        sorted(relevant, key=lambda s: (_instant(s.timestamp), s.statement_id), reverse=True)
    )


def _identity_matches(
    release: ProductRelease, advisory: Advisory
) -> tuple[Purl, ...]:
    """Components with the advisory's package identity, ignoring version."""

    found = []
    for component in sorted(release.components):
        for affected in advisory.affected:
            ecosystem = component.ecosystem
            compatible = (
                ecosystem is None
                or affected.ecosystem.lower() not in _KNOWN_ECOSYSTEMS
                or ecosystem.lower() == affected.ecosystem.lower()
            )
            if compatible and _names_match(component, affected):
                found.append(component)
                break
    return tuple(found)


def _classify(
    release: ProductRelease,
    advisory: Advisory,
    statements: Sequence[VexStatement],
) -> Finding | None:
    outcomes = _component_outcomes(release, advisory)
    identity = _identity_matches(release, advisory)
    if not outcomes and not identity:
        return None
    components = tuple(sorted(component.canonical() for component, _ in outcomes))
    key = release.key
    if advisory.withdrawn:
        if not outcomes:
            return None
        return Finding(key, advisory.advisory_id, UNAFFECTED, "advisory_withdrawn", components, ())

    # A supplier can assert a backported fix outside the published range, so a
    # relevant VEX statement is considered whenever the package identity
    # matches, not only when the version falls inside an OSV range.
    relevant = _relevant_vex(statements, release, advisory) if identity else ()
    if relevant:
        statement = relevant[0]
        components = (
            components
            or tuple(sorted(component.canonical() for component in identity))
        )
        vex_ids = (statement.statement_id,)
        if statement.status == "affected":
            return Finding(key, advisory.advisory_id, AFFECTED, "vex_affected", components, vex_ids)
        if statement.status == "not_affected":
            return Finding(
                key,
                advisory.advisory_id,
                UNAFFECTED,
                f"vex_not_affected:{statement.justification}",
                components,
                vex_ids,
            )
        if statement.status == "fixed":
            return Finding(key, advisory.advisory_id, UNAFFECTED, "vex_fixed", components, vex_ids)
        return Finding(
            key, advisory.advisory_id, UNKNOWN, "vex_under_investigation", components, vex_ids
        )

    if not outcomes:
        return None
    if any(outcome is True for _, outcome in outcomes):
        return Finding(
            key, advisory.advisory_id, AFFECTED, "component_version_matches", components, ()
        )
    return Finding(
        key, advisory.advisory_id, UNKNOWN, "version_comparison_unknown", components, ()
    )


def _unique_advisories(advisories: Iterable[Advisory]) -> tuple[Advisory, ...]:
    seen: dict[str, str] = {}
    ordered = []
    for advisory in advisories:
        if not isinstance(advisory, Advisory):
            raise EngineError("advisories must be Advisory records")
        digest = commitment(advisory.to_dict())
        if advisory.advisory_id in seen:
            raise EngineError(f"duplicate advisory id: {advisory.advisory_id}")
        seen[advisory.advisory_id] = digest
        ordered.append(advisory)
    return tuple(sorted(ordered, key=lambda item: item.advisory_id))


def _unique_releases(releases: Iterable[ProductRelease]) -> tuple[ProductRelease, ...]:
    seen: set[str] = set()
    ordered = []
    for release in releases:
        if not isinstance(release, ProductRelease):
            raise EngineError("releases must be ProductRelease records")
        if release.key in seen:
            raise EngineError(f"duplicate release key: {release.key}")
        seen.add(release.key)
        ordered.append(release)
    return tuple(sorted(ordered, key=lambda item: item.key))


def _unique_vex(statements: Iterable[VexStatement]) -> tuple[VexStatement, ...]:
    seen: dict[str, str] = {}
    ordered = []
    for statement in statements:
        if not isinstance(statement, VexStatement):
            raise EngineError("VEX statements must be VexStatement records")
        digest = commitment(statement.to_dict())
        if statement.statement_id in seen:
            if seen[statement.statement_id] != digest:
                raise EngineError(f"conflicting VEX statement id: {statement.statement_id}")
            continue
        seen[statement.statement_id] = digest
        ordered.append(statement)
    return tuple(sorted(ordered, key=lambda item: item.statement_id))


def _advisory_evidence(
    advisories: Sequence[Advisory], statements: Sequence[VexStatement]
) -> tuple[tuple[str, str], ...]:
    """Advisory digest including the VEX statements that can change it.

    A VEX edit therefore marks the advisory as changed, exactly like an
    advisory edit, and the revalidation cone covers both.
    """

    return tuple(
        (
            advisory.advisory_id,
            commitment(
                {
                    "advisory": advisory.to_dict(),
                    "vex": [
                        statement.to_dict()
                        for statement in statements
                        if statement.vulnerability_id in advisory.identifiers
                    ],
                }
            ),
        )
        for advisory in advisories
    )


def _findings(
    releases: Sequence[ProductRelease],
    advisories: Sequence[Advisory],
    statements: Sequence[VexStatement],
) -> tuple[Finding, ...]:
    found = []
    for release in releases:
        for advisory in advisories:
            finding = _classify(release, advisory, statements)
            if finding is not None:
                found.append(finding)
    return tuple(sorted(found))


def _unmatched_vex(
    releases: Sequence[ProductRelease],
    advisories: Sequence[Advisory],
    statements: Sequence[VexStatement],
) -> tuple[str, ...]:
    identifiers = set().union(*(advisory.identifiers for advisory in advisories)) if advisories else set()
    return tuple(
        sorted(
            statement.statement_id
            for statement in statements
            if statement.vulnerability_id not in identifiers
            or not any(_vex_applies(statement.product_id, release) for release in releases)
        )
    )


@dataclass(frozen=True)
class ImpactReport:
    policy_version: str
    releases: tuple[tuple[str, str], ...]
    advisory_digests: tuple[tuple[str, str], ...]
    vex_digest: str
    findings: tuple[Finding, ...]
    unmatched_vex: tuple[str, ...]

    @property
    def release_keys(self) -> tuple[str, ...]:
        return tuple(key for key, _ in self.releases)

    @property
    def advisory_ids(self) -> tuple[str, ...]:
        return tuple(key for key, _ in self.advisory_digests)

    def status(self, release_key: str, advisory_id: str) -> str | None:
        for finding in self.findings:
            if finding.release_key == release_key and finding.advisory_id == advisory_id:
                return finding.status
        return None

    def counts(self) -> dict[str, int]:
        counter = Counter(finding.status for finding in self.findings)
        return {status: counter.get(status, 0) for status in STATUSES}

    def coverage(self) -> dict[str, int]:
        """Show how much of the release-advisory product space produced findings.

        Findings are deliberately sparse, so this is what distinguishes
        "evaluated and clean" from "never considered".
        """

        pairs = len(self.releases) * len(self.advisory_digests)
        considered = len({(finding.release_key, finding.advisory_id) for finding in self.findings})
        return {
            "release_advisory_pairs": pairs,
            "with_findings": considered,
            "without_findings": pairs - considered,
        }


def impact(
    releases: Iterable[ProductRelease],
    advisories: Iterable[Advisory],
    vex_statements: Iterable[VexStatement] = (),
) -> ImpactReport:
    """Full deterministic classification; the reference for revalidation."""

    ordered_releases = _unique_releases(releases)
    ordered_advisories = _unique_advisories(advisories)
    ordered_vex = _unique_vex(vex_statements)
    return ImpactReport(
        POLICY_VERSION,
        tuple((r.key, commitment(r.to_dict())) for r in ordered_releases),
        _advisory_evidence(ordered_advisories, ordered_vex),
        commitment([statement.to_dict() for statement in ordered_vex]),
        _findings(ordered_releases, ordered_advisories, ordered_vex),
        _unmatched_vex(ordered_releases, ordered_advisories, ordered_vex),
    )


@dataclass(frozen=True)
class Revalidation:
    changed_advisories: tuple[str, ...]
    revalidated_releases: tuple[str, ...]
    reused_releases: tuple[str, ...]
    report: ImpactReport


def revalidate(
    previous: ImpactReport,
    releases: Iterable[ProductRelease],
    advisories: Iterable[Advisory],
    vex_statements: Iterable[VexStatement] = (),
) -> Revalidation:
    """Recompute only releases whose evidence changed; equal to a full run.

    The changed cone contains every release with a previous or new finding for
    a changed advisory, every release whose SBOM changed, and every release
    carrying a changed VEX statement's product. All other findings are reused.
    """

    if not isinstance(previous, ImpactReport):
        raise EngineError("previous must be an ImpactReport")
    ordered_releases = _unique_releases(releases)
    ordered_advisories = _unique_advisories(advisories)
    ordered_vex = _unique_vex(vex_statements)

    current_advisories = dict(_advisory_evidence(ordered_advisories, ordered_vex))
    current_releases = {release.key: commitment(release.to_dict()) for release in ordered_releases}
    changed_advisories = sorted(
        advisory_id
        for advisory_id in set(current_advisories) | {key for key, _ in previous.advisory_digests}
        if current_advisories.get(advisory_id) != dict(previous.advisory_digests).get(advisory_id)
    )
    changed_releases = {
        key
        for key in set(current_releases) | set(previous.release_keys)
        if current_releases.get(key) != dict(previous.releases).get(key)
    }

    cone = set(changed_releases)
    for finding in previous.findings:
        if finding.advisory_id in changed_advisories or finding.release_key in changed_releases:
            if finding.release_key in current_releases:
                cone.add(finding.release_key)
    changed_records = [
        advisory for advisory in ordered_advisories if advisory.advisory_id in changed_advisories
    ]
    for finding in _findings(ordered_releases, changed_records, ordered_vex):
        cone.add(finding.release_key)

    kept = tuple(
        finding
        for finding in previous.findings
        if finding.release_key not in cone
        and finding.advisory_id not in changed_advisories
        and finding.release_key in current_releases
    )
    cone_releases = [release for release in ordered_releases if release.key in cone]
    fresh = _findings(cone_releases, ordered_advisories, ordered_vex)
    report = ImpactReport(
        POLICY_VERSION,
        tuple((r.key, commitment(r.to_dict())) for r in ordered_releases),
        _advisory_evidence(ordered_advisories, ordered_vex),
        commitment([statement.to_dict() for statement in ordered_vex]),
        tuple(sorted(kept + fresh)),
        _unmatched_vex(ordered_releases, ordered_advisories, ordered_vex),
    )
    revalidated = tuple(sorted(cone))
    reused = tuple(sorted(set(current_releases) - cone))
    return Revalidation(tuple(changed_advisories), revalidated, reused, report)
