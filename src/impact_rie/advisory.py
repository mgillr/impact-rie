# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""OSV advisory and OpenVEX ingestion into validated domain records.

Unsupported data is never silently treated as a match: GIT commit ranges are
dropped because they cannot be compared with package versions, unknown
ecosystems stay visible as their declared string, and a VEX claim without its
required justification is refused.
"""

from __future__ import annotations

from typing import Any, Mapping

from .model import (
    Advisory,
    AffectedPackage,
    ValidationError,
    VersionRange,
    VexStatement,
    commitment,
)

WILDCARD_PRODUCT = "*"


class AdvisoryError(ValidationError):
    """An OSV or OpenVEX document violates the ingestion contract."""


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AdvisoryError(f"{field} must be a non-empty string")
    return value


def _osv_ranges(entry: Mapping[str, Any]) -> tuple[VersionRange, ...]:
    raw_ranges = entry.get("ranges") or []
    if not isinstance(raw_ranges, list):
        raise AdvisoryError("OSV ranges must be a list")
    ranges: list[VersionRange] = []
    for raw in raw_ranges:
        if not isinstance(raw, Mapping):
            raise AdvisoryError("OSV range must be an object")
        range_type = raw.get("type")
        if range_type not in ("ECOSYSTEM", "SEMVER"):
            # GIT ranges carry commit hashes, which are not package versions.
            continue
        events = raw.get("events")
        if not isinstance(events, list) or not events:
            raise AdvisoryError("OSV range needs events")
        pending: list[str] = []
        for event in events:
            if not isinstance(event, Mapping) or len(event) != 1:
                raise AdvisoryError("OSV event must have exactly one key")
            for kind, value in event.items():
                text = _text(value, f"OSV event {kind}")
                if kind == "introduced":
                    pending.append(text)
                elif kind in {"fixed", "last_affected"}:
                    start = pending.pop(0) if pending else "0"
                    ranges.append(
                        VersionRange(
                            introduced=start,
                            fixed=text if kind == "fixed" else None,
                            last_affected=text if kind == "last_affected" else None,
                        )
                    )
                elif kind == "limit":
                    continue
                else:
                    raise AdvisoryError(f"unsupported OSV event type: {kind}")
        for start in pending:
            ranges.append(VersionRange(introduced=start))
    return tuple(ranges)


def parse_osv(document: Any) -> Advisory:
    """Parse one OSV record, keeping only version-comparable affected ranges."""

    if not isinstance(document, Mapping):
        raise AdvisoryError("OSV record must be an object")
    advisory_id = _text(document.get("id"), "OSV id")
    raw_affected = document.get("affected")
    if not isinstance(raw_affected, list) or not raw_affected:
        raise AdvisoryError("OSV record needs a non-empty affected list")

    affected: list[AffectedPackage] = []
    for entry in raw_affected:
        if not isinstance(entry, Mapping):
            raise AdvisoryError("OSV affected entry must be an object")
        package = entry.get("package")
        if not isinstance(package, Mapping):
            raise AdvisoryError("OSV affected entry needs a package")
        ecosystem = _text(package.get("ecosystem"), "OSV ecosystem")
        name = _text(package.get("name"), "OSV package name")
        raw_versions = entry.get("versions") or []
        if not isinstance(raw_versions, list):
            raise AdvisoryError("OSV versions must be a list")
        versions = frozenset(
            value for value in raw_versions if isinstance(value, str) and value
        )
        ranges = _osv_ranges(entry)
        if not versions and not ranges:
            continue
        affected.append(AffectedPackage(ecosystem, name, versions, ranges))

    if not affected:
        raise AdvisoryError("OSV record has no version-comparable affected package")
    unique = sorted(
        set(affected), key=lambda item: (item.ecosystem.lower(), item.name.lower(), item.to_dict()["versions"])
    )
    # Absent, null and empty alias lists are all valid: most records have none.
    aliases = document.get("aliases")
    if aliases is None:
        aliases = []
    if not isinstance(aliases, list):
        raise AdvisoryError("OSV aliases must be a list")
    summary = document.get("summary")
    severity: list[str] = []
    raw_severity = document.get("severity")
    if isinstance(raw_severity, list):
        for item in raw_severity:
            if isinstance(item, Mapping) and isinstance(item.get("score"), str):
                severity.append(item["score"])
    database_specific = document.get("database_specific")
    if isinstance(database_specific, Mapping) and isinstance(
        database_specific.get("severity"), str
    ):
        severity.append(database_specific["severity"])
    return Advisory(
        advisory_id,
        tuple(alias for alias in aliases if isinstance(alias, str)),
        tuple(unique),
        bool(document.get("withdrawn")),
        summary if isinstance(summary, str) else "",
        tuple(severity),
    )


def _product_ids(product_list: Any) -> tuple[str, ...]:
    if product_list is None or product_list == []:
        return (WILDCARD_PRODUCT,)
    if not isinstance(product_list, list):
        raise AdvisoryError("OpenVEX products must be a list")
    identifiers = []
    for product in product_list:
        if not isinstance(product, Mapping):
            raise AdvisoryError("OpenVEX product must be an object")
        identifier = product.get("@id")
        if not identifier:
            known = product.get("identifiers")
            identifier = known.get("purl") if isinstance(known, Mapping) else None
        if not identifier:
            raise AdvisoryError("OpenVEX product needs an @id or purl identifier")
        identifiers.append(_text(identifier, "OpenVEX product identifier"))
    return tuple(identifiers)


def parse_openvex(document: Any) -> tuple[VexStatement, ...]:
    """Parse OpenVEX statements, inheriting the document timestamp."""

    if not isinstance(document, Mapping):
        raise AdvisoryError("OpenVEX document must be an object")
    raw_statements = document.get("statements")
    if not isinstance(raw_statements, list) or not raw_statements:
        raise AdvisoryError("OpenVEX document needs statements")
    document_timestamp = document.get("timestamp")
    default_timestamp = document_timestamp if isinstance(document_timestamp, str) else ""

    statements: list[VexStatement] = []
    for entry in raw_statements:
        if not isinstance(entry, Mapping):
            raise AdvisoryError("OpenVEX statement must be an object")
        vulnerability = entry.get("vulnerability")
        if not isinstance(vulnerability, Mapping):
            raise AdvisoryError("OpenVEX statement needs a vulnerability")
        vulnerability_id = _text(vulnerability.get("name"), "OpenVEX vulnerability name")
        status = _text(entry.get("status"), "OpenVEX status")
        justification = entry.get("justification") or ""
        if not isinstance(justification, str):
            raise AdvisoryError("OpenVEX justification must be a string")
        timestamp = entry.get("timestamp") or default_timestamp
        if not isinstance(timestamp, str):
            raise AdvisoryError("OpenVEX timestamp must be a string")
        for product_id in _product_ids(entry.get("products")):
            statement_id = entry.get("@id")
            if not isinstance(statement_id, str) or not statement_id:
                statement_id = "openvex:" + commitment(
                    {
                        "justification": justification,
                        "product": product_id,
                        "status": status,
                        "timestamp": timestamp,
                        "vulnerability": vulnerability_id,
                    }
                )[:16]
            try:
                statements.append(
                    VexStatement(
                        statement_id,
                        product_id,
                        vulnerability_id,
                        status,
                        justification,
                        timestamp,
                    )
                )
            except ValidationError as error:
                raise AdvisoryError(str(error)) from error
    if not statements:
        raise AdvisoryError("OpenVEX document produced no statements")
    return tuple(statements)
