# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Strict immutable domain records and canonical commitments.

Every record validates on construction, is hashable, and round-trips through
its canonical mapping. Canonical JSON is the only byte representation used for
commitments, so equal semantic inputs always produce equal digests.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote

POLICY_VERSION = "impact-policy/1"
ENGINE_VERSION = "0.1.0"

_ECOSYSTEMS = {
    "cargo": "crates.io",
    "golang": "Go",
    "maven": "Maven",
    "npm": "npm",
    "nuget": "NuGet",
    "pypi": "PyPI",
}
_VEX_STATUSES = frozenset({"affected", "fixed", "not_affected", "under_investigation"})

SEVERITY_LEVELS = ("unknown", "low", "medium", "high", "critical")


def severity_level(severity: Iterable[str]) -> str:
    """The highest named level, or ``unknown`` when nothing is recognised.

    CVSS vectors are kept verbatim but are not converted to a level: scoring
    them from a string alone would be a guess.
    """

    mapping = {
        "critical": "critical",
        "high": "high",
        "low": "low",
        "medium": "medium",
        "moderate": "medium",
    }
    levels = {
        mapping[word.strip().lower()]
        for word in severity
        if isinstance(word, str) and word.strip().lower() in mapping
    }
    if not levels:
        return "unknown"
    return max(levels, key=SEVERITY_LEVELS.index)


class ValidationError(ValueError):
    """A domain record violates its schema or invariants."""


def canonical_json(value: Any) -> str:
    """Deterministic ASCII JSON; non-finite numbers are refused."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def commitment(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("ascii")).hexdigest()


def _require_text(value: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    return value


@dataclass(frozen=True, order=True)
class Purl:
    """A deliberately small Package URL subset with a version required."""

    type: str
    name: str
    version: str
    namespace: str = ""
    qualifiers: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if self.type != self.type.lower() or not self.type:
            raise ValidationError("purl type must be non-empty lowercase")
        _require_text(self.name, "purl name")
        _require_text(self.version, "purl version")
        if self.namespace and self.namespace.startswith("/"):
            raise ValidationError("purl namespace must not start with '/'")
        keys = [key for key, _ in self.qualifiers]
        if keys != sorted(keys) or len(keys) != len(set(keys)):
            raise ValidationError("purl qualifiers must be sorted and unique")
        for key, value in self.qualifiers:
            if not key or key != key.lower() or not value:
                raise ValidationError("purl qualifiers need lowercase keys and values")

    @classmethod
    def parse(cls, text: str) -> "Purl":
        if not isinstance(text, str) or not text.startswith("pkg:"):
            raise ValidationError("a package URL must start with 'pkg:'")
        body = text[4:]
        if "#" in body:
            raise ValidationError("purl subpaths are not supported")
        qualifiers: tuple[tuple[str, str], ...] = ()
        if "?" in body:
            body, raw_qualifiers = body.split("?", 1)
            pairs = []
            for item in raw_qualifiers.split("&"):
                key, separator, value = item.partition("=")
                if not separator or not key or not value:
                    raise ValidationError("malformed purl qualifier")
                pairs.append((key, value))
            if [key for key, _ in pairs] != sorted(key for key, _ in pairs):
                raise ValidationError("purl qualifiers must be sorted")
            qualifiers = tuple(pairs)
        path, separator, version = body.rpartition("@")
        if not separator or not version:
            raise ValidationError("a versioned purl is required for impact matching")
        parts = path.split("/")
        if len(parts) < 2 or not parts[0]:
            raise ValidationError("purl needs a type and a name")
        # The spec requires lowercase types; normalise accepted input rather
        # than reject a producer that wrote "PyPI".
        purl_type = parts[0].lower()
        # Purl path segments are percent-encoded by producers; decode them so
        # identity matches the advisory database's plain names (e.g. @scope).
        name = unquote(parts[-1])
        namespace = "/".join(unquote(part) for part in parts[1:-1])
        version = unquote(version)
        if not name:
            raise ValidationError("purl name must be non-empty")
        return cls(purl_type, name, version, namespace, qualifiers)

    @property
    def ecosystem(self) -> str | None:
        return _ECOSYSTEMS.get(self.type)

    def canonical(self) -> str:
        prefix = f"{self.namespace}/" if self.namespace else ""
        suffix = ""
        if self.qualifiers:
            suffix = "?" + "&".join(f"{key}={value}" for key, value in self.qualifiers)
        return f"pkg:{self.type}/{prefix}{self.name}@{self.version}{suffix}"


@dataclass(frozen=True)
class Component:
    purl: Purl
    role: str = "library"

    def __post_init__(self) -> None:
        if not isinstance(self.purl, Purl):
            raise ValidationError("component identity must be a Purl")
        _require_text(self.role, "component role")


@dataclass(frozen=True)
class ProductRelease:
    product_id: str
    release_id: str
    components: frozenset[Purl]

    def __post_init__(self) -> None:
        _require_text(self.product_id, "product_id")
        _require_text(self.release_id, "release_id")
        if not isinstance(self.components, frozenset) or not self.components:
            raise ValidationError("a release needs a non-empty component set")
        if any(not isinstance(purl, Purl) for purl in self.components):
            raise ValidationError("release components must be Purls")

    @property
    def key(self) -> str:
        return f"{self.product_id}@{self.release_id}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "components": sorted(purl.canonical() for purl in self.components),
            "product_id": self.product_id,
            "release_id": self.release_id,
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "ProductRelease":
        try:
            return cls(
                document["product_id"],
                document["release_id"],
                frozenset(Purl.parse(text) for text in document["components"]),
            )
        except (KeyError, TypeError) as error:
            raise ValidationError(f"malformed product release: {error}") from error


@dataclass(frozen=True)
class VersionRange:
    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None

    def __post_init__(self) -> None:
        if self.introduced is None and self.fixed is None and self.last_affected is None:
            raise ValidationError("a version range needs at least one bound")
        if self.fixed is not None and self.last_affected is not None:
            raise ValidationError("a range cannot have both fixed and last_affected")
        for field, value in (
            ("introduced", self.introduced),
            ("fixed", self.fixed),
            ("last_affected", self.last_affected),
        ):
            if value is not None:
                _require_text(value, f"range {field}")

    def to_dict(self) -> dict[str, str]:
        return {
            key: value
            for key, value in (
                ("introduced", self.introduced),
                ("fixed", self.fixed),
                ("last_affected", self.last_affected),
            )
            if value is not None
        }


@dataclass(frozen=True)
class AffectedPackage:
    ecosystem: str
    name: str
    versions: frozenset[str] = frozenset()
    ranges: tuple[VersionRange, ...] = ()

    def __post_init__(self) -> None:
        _require_text(self.ecosystem, "affected ecosystem")
        _require_text(self.name, "affected package name")
        if not self.versions and not self.ranges:
            raise ValidationError("affected package needs versions or ranges")

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "ranges": [item.to_dict() for item in self.ranges],
            "versions": sorted(self.versions),
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "AffectedPackage":
        return cls(
            document["ecosystem"],
            document["name"],
            frozenset(document.get("versions", ())),
            tuple(VersionRange(**item) for item in document.get("ranges", ())),
        )


@dataclass(frozen=True)
class Advisory:
    advisory_id: str
    aliases: tuple[str, ...] = ()
    affected: tuple[AffectedPackage, ...] = ()
    withdrawn: bool = False
    summary: str = ""
    severity: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_text(self.advisory_id, "advisory_id")
        object.__setattr__(
            self,
            "severity",
            tuple(
                sorted(
                    {item.strip() for item in self.severity if isinstance(item, str) and item.strip()}
                )
            ),
        )
        if not self.affected:
            raise ValidationError("an advisory needs at least one affected package")
        if any(not isinstance(item, AffectedPackage) for item in self.affected):
            raise ValidationError("affected entries must be AffectedPackage records")
        normalized = tuple(
            sorted(
                {
                    alias.strip().upper()
                    for alias in self.aliases
                    if isinstance(alias, str) and alias.strip()
                }
                - {self.advisory_id.upper()}
            )
        )
        object.__setattr__(self, "aliases", normalized)

    @property
    def identifiers(self) -> frozenset[str]:
        return frozenset({self.advisory_id, *self.aliases})

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "affected": [item.to_dict() for item in self.affected],
            "aliases": list(self.aliases),
            "severity": list(self.severity),
            "summary": self.summary,
            "withdrawn": self.withdrawn,
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "Advisory":
        try:
            return cls(
                document["advisory_id"],
                tuple(document.get("aliases", ())),
                tuple(AffectedPackage.from_dict(item) for item in document["affected"]),
                bool(document.get("withdrawn", False)),
                document.get("summary", ""),
                tuple(document.get("severity", ())),
            )
        except (KeyError, TypeError) as error:
            raise ValidationError(f"malformed advisory: {error}") from error


@dataclass(frozen=True)
class VexStatement:
    statement_id: str
    product_id: str
    vulnerability_id: str
    status: str
    justification: str = ""
    timestamp: str = ""

    def __post_init__(self) -> None:
        for field, value in (
            ("statement_id", self.statement_id),
            ("product_id", self.product_id),
            ("vulnerability_id", self.vulnerability_id),
        ):
            _require_text(value, field)
        if self.status not in _VEX_STATUSES:
            raise ValidationError(f"unknown VEX status: {self.status!r}")
        if self.status == "not_affected" and not self.justification.strip():
            raise ValidationError("not_affected requires a justification")

    def to_dict(self) -> dict[str, str]:
        return {
            "justification": self.justification,
            "product_id": self.product_id,
            "statement_id": self.statement_id,
            "status": self.status,
            "timestamp": self.timestamp,
            "vulnerability_id": self.vulnerability_id,
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "VexStatement":
        try:
            return cls(
                document["statement_id"],
                document["product_id"],
                document["vulnerability_id"],
                document["status"],
                document.get("justification", ""),
                document.get("timestamp", ""),
            )
        except (KeyError, TypeError) as error:
            raise ValidationError(f"malformed VEX statement: {error}") from error
