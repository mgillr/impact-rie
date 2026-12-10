# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Multi-site deployment inventory and deterministic per-site impact views.

One release can be installed at many sites and one site can run many releases.
Each site gets an independent view and receipt over the same global evidence,
so a revocation's snowball is visible per site without inventing different
global candidates.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any, Iterable, Mapping

from .engine import STATUSES, Finding, ImpactReport, impact
from .model import (
    Advisory,
    ProductRelease,
    ValidationError,
    VexStatement,
    commitment,
)


class InventoryError(ValidationError):
    """The deployment inventory is inconsistent."""


def _text(value: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InventoryError(f"{field} must be a non-empty string")
    return value


@dataclass(frozen=True)
class Site:
    site_id: str
    region: str = ""

    def __post_init__(self) -> None:
        _text(self.site_id, "site_id")

    def to_dict(self) -> dict[str, str]:
        return {"region": self.region, "site_id": self.site_id}


@dataclass(frozen=True)
class Installation:
    installation_id: str
    site_id: str
    release_key: str
    environment: str = "production"

    def __post_init__(self) -> None:
        _text(self.installation_id, "installation_id")
        _text(self.site_id, "site_id")
        _text(self.release_key, "release_key")
        if "@" not in self.release_key:
            raise InventoryError("release_key must be 'product@release'")

    def to_dict(self) -> dict[str, str]:
        return {
            "environment": self.environment,
            "installation_id": self.installation_id,
            "release_key": self.release_key,
            "site_id": self.site_id,
        }


@dataclass(frozen=True)
class DeploymentInventory:
    sites: tuple[Site, ...]
    installations: tuple[Installation, ...]

    def __post_init__(self) -> None:
        ordered_sites = tuple(sorted(self.sites, key=lambda item: item.site_id))
        ordered_installations = tuple(
            sorted(self.installations, key=lambda item: item.installation_id)
        )
        site_ids = [site.site_id for site in ordered_sites]
        installation_ids = [item.installation_id for item in ordered_installations]
        if len(site_ids) != len(set(site_ids)):
            raise InventoryError("duplicate site id")
        if len(installation_ids) != len(set(installation_ids)):
            raise InventoryError("duplicate installation id")
        known = set(site_ids)
        for installation in ordered_installations:
            if installation.site_id not in known:
                raise InventoryError(
                    f"installation {installation.installation_id} references unknown site {installation.site_id}"
                )
        object.__setattr__(self, "sites", ordered_sites)
        object.__setattr__(self, "installations", ordered_installations)

    def releases_for_site(self, site_id: str) -> tuple[str, ...]:
        if site_id not in {site.site_id for site in self.sites}:
            raise InventoryError(f"unknown site: {site_id}")
        return tuple(
            sorted(
                {
                    item.release_key
                    for item in self.installations
                    if item.site_id == site_id
                }
            )
        )

    def sites_for_release(self, release_key: str) -> tuple[str, ...]:
        return tuple(
            sorted(
                {
                    item.site_id
                    for item in self.installations
                    if item.release_key == release_key
                }
            )
        )

    def release_keys(self) -> frozenset[str]:
        return frozenset(item.release_key for item in self.installations)

    def digest(self) -> str:
        return commitment(
            {
                "installations": [item.to_dict() for item in self.installations],
                "sites": [site.to_dict() for site in self.sites],
            }
        )


@dataclass(frozen=True)
class SiteView:
    site_id: str
    release_keys: tuple[str, ...]
    findings: tuple[Finding, ...]
    status_counts: tuple[tuple[str, int], ...]
    receipt_digest: str

    def status(self, release_key: str, advisory_id: str) -> str | None:
        for finding in self.findings:
            if finding.release_key == release_key and finding.advisory_id == advisory_id:
                return finding.status
        return None

    def counts(self) -> dict[str, int]:
        return dict(self.status_counts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "findings": [asdict(finding) for finding in self.findings],
            "receipt_digest": self.receipt_digest,
            "release_keys": list(self.release_keys),
            "site_id": self.site_id,
            "status_counts": [list(item) for item in self.status_counts],
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "SiteView":
        return cls(
            document["site_id"],
            tuple(document["release_keys"]),
            tuple(
                Finding(
                    item["release_key"],
                    item["advisory_id"],
                    item["status"],
                    item["reason"],
                    tuple(item.get("components", ())),
                    tuple(item.get("vex_ids", ())),
                )
                for item in document["findings"]
            ),
            tuple(tuple(item) for item in document["status_counts"]),
            document["receipt_digest"],
        )


def _report_to_dict(report: ImpactReport) -> dict[str, Any]:
    return {
        "advisory_digests": [list(item) for item in report.advisory_digests],
        "findings": [asdict(finding) for finding in report.findings],
        "policy_version": report.policy_version,
        "releases": [list(item) for item in report.releases],
        "unmatched_vex": list(report.unmatched_vex),
        "vex_digest": report.vex_digest,
    }


def _report_from_dict(document: Mapping[str, Any]) -> ImpactReport:
    return ImpactReport(
        document["policy_version"],
        tuple(tuple(item) for item in document["releases"]),
        tuple(tuple(item) for item in document["advisory_digests"]),
        document["vex_digest"],
        tuple(
            Finding(
                item["release_key"],
                item["advisory_id"],
                item["status"],
                item["reason"],
                tuple(item.get("components", ())),
                tuple(item.get("vex_ids", ())),
            )
            for item in document["findings"]
        ),
        tuple(document["unmatched_vex"]),
    )


@dataclass(frozen=True)
class SiteImpactReport:
    inventory_digest: str
    report: ImpactReport
    views: tuple[SiteView, ...]

    def view(self, site_id: str) -> SiteView:
        for view in self.views:
            if view.site_id == site_id:
                return view
        raise InventoryError(f"unknown site: {site_id}")

    def digest(self) -> str:
        return commitment(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "inventory_digest": self.inventory_digest,
            "report": _report_to_dict(self.report),
            "views": [view.to_dict() for view in self.views],
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "SiteImpactReport":
        return cls(
            document["inventory_digest"],
            _report_from_dict(document["report"]),
            tuple(SiteView.from_dict(item) for item in document["views"]),
        )


def site_impact(
    inventory: DeploymentInventory,
    releases: Iterable[ProductRelease],
    advisories: Iterable[Advisory],
    vex_statements: Iterable[VexStatement] = (),
) -> SiteImpactReport:
    """Aggregate the same global impact across every site in the inventory."""

    if not isinstance(inventory, DeploymentInventory):
        raise InventoryError("inventory must be a DeploymentInventory")
    release_list = tuple(releases)
    known = {release.key for release in release_list}
    unknown = sorted(inventory.release_keys() - known)
    if unknown:
        raise InventoryError(f"installations reference unknown releases: {unknown}")
    report = impact(release_list, advisories, vex_statements)

    views = []
    for site in inventory.sites:
        keys = inventory.releases_for_site(site.site_id)
        findings = tuple(
            finding for finding in report.findings if finding.release_key in set(keys)
        )
        counter = Counter(finding.status for finding in findings)
        counts = tuple((status, counter.get(status, 0)) for status in STATUSES)
        receipt = commitment(
            {
                "findings": [asdict(finding) for finding in findings],
                "release_keys": list(keys),
                "site": site.to_dict(),
            }
        )
        views.append(SiteView(site.site_id, keys, findings, counts, receipt))
    return SiteImpactReport(inventory.digest(), report, tuple(views))
