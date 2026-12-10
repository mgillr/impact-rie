# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Canonical evidence bundles and independently re-executable receipts.

A receipt commits to the canonical inputs, policy and engine versions, the
per-release outcomes and the complete findings. Verification re-runs the
engine and compares every commitment; a matching hash alone is never treated
as proof.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from .engine import Finding, ImpactReport, impact
from .model import (
    ENGINE_VERSION,
    POLICY_VERSION,
    Advisory,
    ProductRelease,
    ValidationError,
    VexStatement,
    canonical_json,
    commitment,
)

BUNDLE_SCHEMA = "impact-bundle/1"


class ReceiptError(ValidationError):
    """A bundle or receipt is malformed or fails re-execution."""


def _finding_from_dict(document: Mapping[str, Any]) -> Finding:
    return Finding(
        document["release_key"],
        document["advisory_id"],
        document["status"],
        document["reason"],
        tuple(document.get("components", ())),
        tuple(document.get("vex_ids", ())),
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
    try:
        return ImpactReport(
            document["policy_version"],
            tuple(tuple(item) for item in document["releases"]),
            tuple(tuple(item) for item in document["advisory_digests"]),
            document["vex_digest"],
            tuple(_finding_from_dict(item) for item in document["findings"]),
            tuple(document["unmatched_vex"]),
        )
    except (KeyError, TypeError) as error:
        raise ReceiptError(f"malformed impact report: {error}") from error


@dataclass(frozen=True)
class Receipt:
    inputs_digest: str
    policy_version: str
    engine_version: str
    per_release: tuple[tuple[str, str], ...]
    findings_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine_version": self.engine_version,
            "findings_digest": self.findings_digest,
            "inputs_digest": self.inputs_digest,
            "per_release": [list(item) for item in self.per_release],
            "policy_version": self.policy_version,
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "Receipt":
        try:
            return cls(
                document["inputs_digest"],
                document["policy_version"],
                document["engine_version"],
                tuple(tuple(item) for item in document["per_release"]),
                document["findings_digest"],
            )
        except (KeyError, TypeError) as error:
            raise ReceiptError(f"malformed receipt: {error}") from error

    def digest(self) -> str:
        return commitment(self.to_dict())


def _canonical_provenance(
    provenance: Iterable[tuple[str, str]],
) -> tuple[tuple[str, str], ...]:
    entries = []
    for entry in provenance:
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            raise ReceiptError("provenance entries must be (key, value) pairs")
        key, value = entry
        if not isinstance(key, str) or not key or not isinstance(value, str) or not value:
            raise ReceiptError("provenance keys and values must be non-empty strings")
        entries.append((key, value))
    ordered = tuple(sorted(entries))
    if len({key for key, _ in ordered}) != len(ordered):
        raise ReceiptError("provenance keys must be unique")
    return ordered


@dataclass(frozen=True)
class EvidenceBundle:
    releases: tuple[ProductRelease, ...]
    advisories: tuple[Advisory, ...]
    vex: tuple[VexStatement, ...]
    report: ImpactReport
    receipt: Receipt
    policy_version: str = POLICY_VERSION
    engine_version: str = ENGINE_VERSION
    provenance: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisories": [item.to_dict() for item in self.advisories],
            "engine_version": self.engine_version,
            "policy_version": self.policy_version,
            "provenance": [list(item) for item in self.provenance],
            "receipt": self.receipt.to_dict(),
            "releases": [item.to_dict() for item in self.releases],
            "report": _report_to_dict(self.report),
            "schema": BUNDLE_SCHEMA,
            "vex": [item.to_dict() for item in self.vex],
        }

    @classmethod
    def from_dict(cls, document: Any) -> "EvidenceBundle":
        if not isinstance(document, Mapping) or document.get("schema") != BUNDLE_SCHEMA:
            raise ReceiptError(f"expected schema {BUNDLE_SCHEMA}")
        try:
            releases = tuple(ProductRelease.from_dict(item) for item in document["releases"])
            advisories = tuple(Advisory.from_dict(item) for item in document["advisories"])
            vex = tuple(VexStatement.from_dict(item) for item in document["vex"])
            raw_provenance = tuple(
                tuple(item) for item in document.get("provenance", ())
            )
            if list(raw_provenance) != sorted(raw_provenance):
                raise ReceiptError("bundle is not canonical: provenance is unsorted")
            provenance = _canonical_provenance(raw_provenance)
        except (KeyError, TypeError, ValueError) as error:
            raise ReceiptError(f"malformed bundle: {error}") from error
        if [item.key for item in releases] != sorted(item.key for item in releases):
            raise ReceiptError("bundle is not canonical: releases are unsorted")
        if [item.advisory_id for item in advisories] != sorted(
            item.advisory_id for item in advisories
        ):
            raise ReceiptError("bundle is not canonical: advisories are unsorted")
        if [item.statement_id for item in vex] != sorted(item.statement_id for item in vex):
            raise ReceiptError("bundle is not canonical: VEX statements are unsorted")
        return cls(
            releases,
            advisories,
            vex,
            _report_from_dict(document["report"]),
            Receipt.from_dict(document["receipt"]),
            document["policy_version"],
            document["engine_version"],
            provenance,
        )

    def to_canonical_json(self) -> str:
        return canonical_json(self.to_dict())


def _receipt_for(
    releases: tuple[ProductRelease, ...],
    advisories: tuple[Advisory, ...],
    vex: tuple[VexStatement, ...],
    report: ImpactReport,
    provenance: tuple[tuple[str, str], ...] = (),
) -> Receipt:
    inputs_digest = commitment(
        {
            "advisories": [item.to_dict() for item in advisories],
            "engine_version": ENGINE_VERSION,
            "policy_version": POLICY_VERSION,
            "provenance": [list(item) for item in provenance],
            "releases": [item.to_dict() for item in releases],
            "vex": [item.to_dict() for item in vex],
        }
    )
    per_release = tuple(
        (
            release.key,
            commitment(
                [asdict(finding) for finding in report.findings if finding.release_key == release.key]
            ),
        )
        for release in releases
    )
    return Receipt(
        inputs_digest,
        POLICY_VERSION,
        ENGINE_VERSION,
        per_release,
        commitment([asdict(finding) for finding in report.findings]),
    )


def make_bundle(
    releases: Iterable[ProductRelease],
    advisories: Iterable[Advisory],
    vex: Iterable[VexStatement] = (),
    provenance: Iterable[tuple[str, str]] = (),
) -> EvidenceBundle:
    """Canonically order, classify and commit one evidence set."""

    ordered_releases = tuple(sorted(releases, key=lambda item: item.key))
    ordered_advisories = tuple(sorted(advisories, key=lambda item: item.advisory_id))
    ordered_vex = tuple(sorted(vex, key=lambda item: item.statement_id))
    ordered_provenance = _canonical_provenance(provenance)
    if not ordered_releases:
        raise ReceiptError("a bundle needs at least one release")
    report = impact(ordered_releases, ordered_advisories, ordered_vex)
    return EvidenceBundle(
        ordered_releases,
        ordered_advisories,
        ordered_vex,
        report,
        _receipt_for(
            ordered_releases, ordered_advisories, ordered_vex, report, ordered_provenance
        ),
        provenance=ordered_provenance,
    )


def verify_bundle(bundle: EvidenceBundle) -> bool:
    """Re-execute the bundle and compare every commitment."""

    if not isinstance(bundle, EvidenceBundle):
        raise ReceiptError("expected an EvidenceBundle")
    if bundle.policy_version != POLICY_VERSION:
        raise ReceiptError("policy version does not match this engine")
    if bundle.engine_version != ENGINE_VERSION:
        raise ReceiptError("engine version does not match this build")
    expected_report = impact(bundle.releases, bundle.advisories, bundle.vex)
    if expected_report != bundle.report:
        raise ReceiptError("report does not match re-execution of the bundled inputs")
    expected_receipt = _receipt_for(
        bundle.releases,
        bundle.advisories,
        bundle.vex,
        expected_report,
        _canonical_provenance(bundle.provenance),
    )
    if expected_receipt != bundle.receipt:
        raise ReceiptError("receipt does not match re-execution of the bundled inputs")
    return True


def save_bundle(path: str | Path, bundle: EvidenceBundle) -> None:
    Path(path).write_text(bundle.to_canonical_json() + "\n", encoding="ascii")


def load_bundle(path: str | Path) -> EvidenceBundle:
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ReceiptError(f"cannot read bundle {path}: {error}") from error
    return EvidenceBundle.from_dict(document)
