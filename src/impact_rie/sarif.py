# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""SARIF 2.1.0 export of an impact report.

SARIF carries the finding and the evidence digest; it does not add severity
that the advisory did not supply.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Iterable

from .engine import AFFECTED, UNAFFECTED, UNKNOWN, ImpactReport
from .model import Advisory, commitment, severity_level

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVELS = {AFFECTED: "error", UNKNOWN: "warning", UNAFFECTED: "note"}


def _report_digest(report: ImpactReport) -> str:
    return commitment(
        {
            "advisory_digests": [list(item) for item in report.advisory_digests],
            "findings": [asdict(finding) for finding in report.findings],
            "releases": [list(item) for item in report.releases],
            "vex_digest": report.vex_digest,
        }
    )


def sarif_report(
    report: ImpactReport,
    advisories: Iterable[Advisory] = (),
    receipt: str | None = None,
) -> dict:
    """Build a deterministic SARIF document from one impact report."""

    if not isinstance(report, ImpactReport):
        raise TypeError("sarif_report expects an ImpactReport")
    by_id = {advisory.advisory_id: advisory for advisory in advisories}
    rules = []
    for advisory_id in sorted({finding.advisory_id for finding in report.findings}):
        advisory = by_id.get(advisory_id)
        rules.append(
            {
                "id": advisory_id,
                "shortDescription": {
                    "text": (advisory.summary if advisory and advisory.summary else advisory_id)
                },
                "properties": {
                    "identifiers": sorted(advisory.identifiers) if advisory else [advisory_id],
                    "severity": severity_level(advisory.severity) if advisory else "unknown",
                },
            }
        )

    results = []
    for finding in sorted(report.findings, key=lambda item: (item.advisory_id, item.release_key)):
        fingerprint = commitment(
            {
                "advisory": finding.advisory_id,
                "components": list(finding.components),
                "release": finding.release_key,
                "status": finding.status,
            }
        )
        results.append(
            {
                "ruleId": finding.advisory_id,
                "level": _LEVELS.get(finding.status, "note"),
                "message": {
                    "text": f"{finding.release_key} {finding.status}: {finding.reason}"
                },
                "locations": [
                    {
                        "logicalLocations": [
                            {"fullyQualifiedName": finding.release_key, "kind": "product-release"}
                        ]
                    }
                ],
                "partialFingerprints": {"impactFinding/v1": fingerprint[:32]},
                "properties": {
                    "components": list(finding.components),
                    "status": finding.status,
                    "vex_ids": list(finding.vex_ids),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "runs": [
            {
                "results": results,
                "tool": {
                    "driver": {
                        "informationUri": "https://github.com/mgillr/impact-rie",
                        "name": "impact-rie",
                        "rules": rules,
                        "version": "0.1.0",
                    }
                },
                "properties": {"receipt": receipt or _report_digest(report)},
            }
        ],
        "version": SARIF_VERSION,
    }
