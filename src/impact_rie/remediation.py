# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Evidence-backed remediation proposals and CI payloads.

The planner never merges: it names the upgrade or the reason a human must
review, and every payload carries ``auto_merge: false`` plus the plan digest.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Any, Iterable, Mapping

from .engine import AFFECTED, ImpactReport, compare_versions
from .model import (
    Advisory,
    ProductRelease,
    Purl,
    ValidationError,
    commitment,
)

SCHEMA = "impact-remediation/1"


class RemediationError(ValidationError):
    """A remediation input or plan violates the contract."""


@dataclass(frozen=True, order=True)
class RemediationAction:
    release_key: str
    advisory_id: str
    component: str
    current_version: str
    proposed_version: str
    reason: str
    confidence: str

    def to_dict(self) -> dict[str, str]:
        return {
            "advisory_id": self.advisory_id,
            "component": self.component,
            "confidence": self.confidence,
            "current_version": self.current_version,
            "proposed_version": self.proposed_version,
            "reason": self.reason,
            "release_key": self.release_key,
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "RemediationAction":
        try:
            return cls(
                document["release_key"],
                document["advisory_id"],
                document["component"],
                document["current_version"],
                document["proposed_version"],
                document["reason"],
                document["confidence"],
            )
        except (KeyError, TypeError) as error:
            raise RemediationError(f"malformed action: {error}") from error


def _package_matches(component: Purl, ecosystem: str, name: str) -> bool:
    if component.ecosystem is None:
        return False
    if component.ecosystem.lower() != ecosystem.lower():
        return False
    full = f"{component.namespace}/{component.name}" if component.namespace else component.name
    if ecosystem.lower() == "pypi":
        return re.sub(r"[-_.]+", "-", full).lower() == re.sub(r"[-_.]+", "-", name).lower()
    return full == name


def _fixed_versions(component: Purl, advisory: Advisory) -> tuple[str, ...]:
    found = set()
    for affected in advisory.affected:
        if not _package_matches(component, affected.ecosystem, affected.name):
            continue
        for version_range in affected.ranges:
            if version_range.fixed:
                found.add(version_range.fixed)
    return tuple(sorted(found))


def _maximum_comparable(versions: tuple[str, ...]) -> str | None:
    best = versions[0]
    for candidate in versions[1:]:
        order = compare_versions(candidate, best)
        if order is None:
            return None
        if order > 0:
            best = candidate
    return best


def _action_for(
    release_key: str, advisory_id: str, component: Purl, advisory: Advisory
) -> RemediationAction:
    fixed = _fixed_versions(component, advisory)
    base = (release_key, advisory_id, component.canonical(), component.version)
    if not fixed:
        return RemediationAction(*base, "", "no_fixed_version", "manual")
    best = _maximum_comparable(fixed)
    if best is None:
        return RemediationAction(*base, "", "incomparable_fixed_versions", "manual")
    order = compare_versions(component.version, best)
    if order is None:
        return RemediationAction(*base, best, "incomparable_version", "manual")
    if order < 0:
        return RemediationAction(*base, best, "upgrade_to_fixed", "certain")
    return RemediationAction(*base, best, "affected_despite_fixed_version", "manual")


@dataclass(frozen=True)
class RemediationPlan:
    actions: tuple[RemediationAction, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "actions": [action.to_dict() for action in self.actions],
            "auto_merge": False,
            "schema": SCHEMA,
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "RemediationPlan":
        if not isinstance(document, Mapping) or document.get("schema") != SCHEMA:
            raise RemediationError(f"expected schema {SCHEMA}")
        if document.get("auto_merge") is not False:
            raise RemediationError("a remediation plan may never enable auto-merge")
        try:
            return cls(
                tuple(
                    RemediationAction.from_dict(item) for item in document["actions"]
                )
            )
        except (KeyError, TypeError) as error:
            raise RemediationError(f"malformed plan: {error}") from error

    def digest(self) -> str:
        return commitment(self.to_dict())

    def to_workflow_payload(self) -> dict[str, Any]:
        return {
            "client_payload": {
                "actions": [action.to_dict() for action in self.actions],
                "auto_merge": False,
                "plan_digest": self.digest(),
            },
            "event_type": "impact-remediation",
        }

    def to_pr_body(self) -> str:
        if not self.actions:
            return (
                "## Revocation impact remediation proposal\n\n"
                f"Plan digest: `{self.digest()}`\n\n"
                "No remediation actions: no affected or unknown findings in this bundle.\n"
                "Auto-merge is disabled.\n"
            )
        lines = [
            "## Revocation impact remediation proposal",
            "",
            f"Plan digest: `{self.digest()}`",
            "",
            "Auto-merge is disabled. This plan is a proposal that requires human review.",
            "",
            "| Release | Advisory | Component | Current | Proposed | Reason | Confidence |",
            "|---|---|---|---|---|---|---|",
        ]
        for action in self.actions:
            proposed = action.proposed_version or "manual review"
            lines.append(
                f"| {action.release_key} | {action.advisory_id} | {action.component} | "
                f"{action.current_version} | {proposed} | {action.reason} | {action.confidence} |"
            )
        manual = [action for action in self.actions if action.confidence == "manual"]
        if manual:
            lines += [
                "",
                f"{len(manual)} action(s) need manual review; no version was chosen for them.",
            ]
        return "\n".join(lines) + "\n"


def plan_remediation(
    report: ImpactReport,
    advisories: Iterable[Advisory],
    releases: Iterable[ProductRelease],
) -> RemediationPlan:
    """Propose deterministic actions for every affected finding."""

    if not isinstance(report, ImpactReport):
        raise RemediationError("report must be an ImpactReport")
    advisory_map: dict[str, Advisory] = {}
    for advisory in advisories:
        if advisory.advisory_id in advisory_map:
            raise RemediationError(f"duplicate advisory id: {advisory.advisory_id}")
        advisory_map[advisory.advisory_id] = advisory
    release_map = {release.key: release for release in releases}
    actions: set[RemediationAction] = set()
    for finding in report.findings:
        if finding.status not in (AFFECTED, "unknown"):
            continue
        advisory = advisory_map.get(finding.advisory_id)
        if advisory is None:
            raise RemediationError(
                f"finding references unknown advisory {finding.advisory_id}"
            )
        if finding.release_key not in release_map:
            raise RemediationError(
                f"finding references unknown release {finding.release_key}"
            )
        if not finding.components:
            raise RemediationError("an affected finding must name a component")
        component = Purl.parse(finding.components[0])
        action = _action_for(finding.release_key, finding.advisory_id, component, advisory)
        if finding.status == "unknown":
            # Undecided evidence is never an automatic upgrade.
            kept_reason = action.reason if action.reason.startswith("incomparable") or action.reason == "no_fixed_version" else "unknown_requires_review"
            action = replace(
                action,
                proposed_version="",
                reason=kept_reason,
                confidence="manual",
            )
        actions.add(action)
    return RemediationPlan(tuple(sorted(actions)))
