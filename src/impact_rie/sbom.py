# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""CycloneDX and SPDX 2.x JSON to canonical product releases.

Only component identity is extracted. Nested CycloneDX component trees,
dependency relationships and license data are deliberately out of scope for
this milestone; skipping them is documented rather than guessed.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ElementTree
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Iterable, Mapping

from .model import ProductRelease, Purl, ValidationError, commitment


class SbomError(ValidationError):
    """The document is not a usable CycloneDX or SPDX SBOM."""


@dataclass(frozen=True)
class SbomReport:
    release: ProductRelease
    skipped_components: tuple[str, ...]
    format: str
    dependencies: tuple[tuple[Purl, tuple[Purl, ...]], ...] = ()
    unresolved_references: tuple[str, ...] = ()

    @property
    def skipped_ratio(self) -> Fraction:
        """Share of declared components with no usable identity."""

        total = len(self.release.components) + len(self.skipped_components)
        return Fraction(len(self.skipped_components), total) if total else Fraction(0)


def _iter_cyclonedx_entries(entries: Iterable[Any]) -> Iterable[Mapping[str, Any]]:
    """Nested components are real dependencies; walk all of them iteratively."""

    stack = list(entries)
    while stack:
        entry = stack.pop()
        if not isinstance(entry, Mapping):
            raise SbomError("CycloneDX components must be objects")
        yield entry
        nested = entry.get("components")
        if nested is not None:
            if not isinstance(nested, list):
                raise SbomError("nested CycloneDX components must be a list")
            stack.extend(nested)


def _dependency_graph(
    raw: Any, ref_to_purl: Mapping[str, Purl]
) -> tuple[tuple[tuple[Purl, tuple[Purl, ...]], ...], tuple[str, ...]]:
    """Canonical purl edges from ref-based declarations; unknown refs are kept."""

    if raw is None:
        return (), ()
    if not isinstance(raw, list):
        raise SbomError("dependency declarations must be a list")
    edges: dict[Purl, set[Purl]] = {}
    unresolved: set[str] = set()
    for entry in raw:
        if not isinstance(entry, Mapping):
            raise SbomError("dependency entries must be objects")
        source_ref = entry.get("ref", entry.get("spdxElementId"))
        target_refs = entry.get("dependsOn")
        if target_refs is None and entry.get("relationshipType") == "DEPENDS_ON":
            target_refs = [entry.get("relatedSpdxElement")]
        if target_refs is None:
            continue
        if not isinstance(target_refs, list):
            raise SbomError("dependency targets must be a list")
        source = ref_to_purl.get(str(source_ref))
        if source is None:
            unresolved.add(str(source_ref))
            unresolved.update(str(target) for target in target_refs)
            continue
        for target_ref in target_refs:
            target = ref_to_purl.get(str(target_ref))
            if target is None:
                unresolved.add(str(target_ref))
            elif target != source:
                edges.setdefault(source, set()).add(target)
    return (
        tuple((source, tuple(sorted(targets))) for source, targets in sorted(edges.items())),
        tuple(sorted(unresolved)),
    )


def transitive_dependencies(
    dependencies: Iterable[tuple[Purl, Iterable[Purl]]], roots: Iterable[Purl]
) -> frozenset[Purl]:
    """Every node reachable from the roots; cycle-safe."""

    adjacency = {source: tuple(targets) for source, targets in dependencies}
    reached: set[Purl] = set()
    pending = list(roots)
    while pending:
        current = pending.pop()
        for child in adjacency.get(current, ()):
            if child not in reached:
                reached.add(child)
                pending.append(child)
    return frozenset(reached)


def _purl_or_none(value: Any) -> Purl | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return Purl.parse(value)
    except ValidationError:
        return None


def _canonical_components(
    entries: Iterable[tuple[str, Iterable[Any]]],
) -> tuple[frozenset[Purl], tuple[str, ...]]:
    found: set[Purl] = set()
    skipped: list[str] = []
    for identifier, purl_values in entries:
        purls = [parsed for value in purl_values if (parsed := _purl_or_none(value))]
        if not purls:
            skipped.append(identifier)
        else:
            found.update(purls)
    return frozenset(found), tuple(sorted(skipped))


def _auto_release_id(components: frozenset[Purl]) -> str:
    return "auto-" + commitment(sorted(purl.canonical() for purl in components))[:16]


def _parse_cyclonedx(document: Mapping[str, Any]) -> SbomReport:
    entries = document.get("components")
    if not isinstance(entries, list) or not entries:
        raise SbomError("CycloneDX document has no components")
    flat_entries = tuple(_iter_cyclonedx_entries(entries))
    components, skipped = _canonical_components(
        (
            str(entry.get("name") or entry.get("bom-ref") or "<unnamed>"),
            (entry.get("purl"),),
        )
        for entry in flat_entries
    )
    if not components:
        raise SbomError("CycloneDX document has no usable purl components")
    metadata = document.get("metadata") or {}
    product = metadata.get("component") if isinstance(metadata, Mapping) else None
    product = product if isinstance(product, Mapping) else {}
    product_id = product.get("name")
    if not isinstance(product_id, str) or not product_id:
        product_id = "cyclonedx:unnamed"
    release_id = product.get("version")
    if not isinstance(release_id, str) or not release_id:
        release_id = _auto_release_id(components)
    ref_to_purl: dict[str, Purl] = {}
    for entry, purl in [(product, _purl_or_none(product.get("purl")))] + [
        (entry, _purl_or_none(entry.get("purl"))) for entry in flat_entries
    ]:
        if purl is not None:
            ref_to_purl[str(entry.get("bom-ref") or purl.canonical())] = purl
    dependencies, unresolved = _dependency_graph(
        document.get("dependencies"), ref_to_purl
    )
    return SbomReport(
        ProductRelease(product_id, release_id, components),
        skipped,
        "cyclonedx",
        dependencies,
        unresolved,
    )


def _spdx_purls(package: Mapping[str, Any]) -> list[str]:
    values = []
    refs = package.get("externalRefs") or []
    if not isinstance(refs, list):
        return values
    for reference in refs:
        if not isinstance(reference, Mapping):
            continue
        if str(reference.get("referenceType", "")).lower() != "purl":
            continue
        locator = reference.get("referenceLocator")
        if isinstance(locator, str):
            values.append(locator)
    return values


def _parse_spdx(document: Mapping[str, Any]) -> SbomReport:
    packages = document.get("packages")
    if not isinstance(packages, list) or not packages:
        raise SbomError("SPDX document has no packages")
    if any(not isinstance(package, Mapping) for package in packages):
        raise SbomError("SPDX packages must be objects")
    described = document.get("documentDescribes") or []
    if not isinstance(described, list):
        raise SbomError("documentDescribes must be a list")
    described_ids = {item for item in described if isinstance(item, str)}
    product_package = next(
        (package for package in packages if package.get("SPDXID") in described_ids),
        None,
    )
    components, skipped = _canonical_components(
        (
            str(package.get("name") or package.get("SPDXID") or "<unnamed>"),
            _spdx_purls(package),
        )
        for package in packages
        if package is not product_package
    )
    if not components:
        raise SbomError("SPDX document has no usable purl components")
    if product_package is not None:
        product_id = product_package.get("name") or "spdx:unnamed"
        release_id = product_package.get("versionInfo")
    else:
        product_id = document.get("name") or "spdx:unnamed"
        release_id = None
    if not isinstance(product_id, str) or not product_id:
        product_id = "spdx:unnamed"
    if not isinstance(release_id, str) or not release_id:
        release_id = _auto_release_id(components)
    ref_to_purl: dict[str, Purl] = {}
    for package in packages:
        purl = next(
            (parsed for value in _spdx_purls(package) if (parsed := _purl_or_none(value))),
            None,
        )
        if purl is not None and package.get("SPDXID"):
            ref_to_purl[str(package["SPDXID"])] = purl
    dependencies, unresolved = _dependency_graph(
        document.get("relationships"), ref_to_purl
    )
    return SbomReport(
        ProductRelease(product_id, release_id, components),
        skipped,
        "spdx",
        dependencies,
        unresolved,
    )


def parse_sbom(
    document: Any, max_skipped_ratio: Fraction | None = None
) -> SbomReport:
    """Dispatch on the document's declared format and fail closed.

    ``max_skipped_ratio`` refuses a document whose share of declared components
    without usable identity exceeds the bound.
    """

    if not isinstance(document, Mapping):
        raise SbomError("SBOM must be a JSON object")
    if document.get("bomFormat") == "CycloneDX":
        report = _parse_cyclonedx(document)
    elif str(document.get("spdxVersion", "")).startswith("SPDX-2"):
        report = _parse_spdx(document)
    else:
        raise SbomError("document is neither CycloneDX nor SPDX 2.x")
    if max_skipped_ratio is not None and report.skipped_ratio > max_skipped_ratio:
        raise SbomError(
            f"skipped ratio {report.skipped_ratio} exceeds the allowed {max_skipped_ratio}: "
            f"{len(report.skipped_components)} of "
            f"{len(report.release.components) + len(report.skipped_components)} components "
            "have no usable identity"
        )
    return report


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(element: ElementTree.Element, name: str) -> ElementTree.Element | None:
    return next((item for item in element if _local(item.tag) == name), None)


def _children(element: ElementTree.Element, name: str) -> list[ElementTree.Element]:
    return [item for item in element if _local(item.tag) == name]


def _text(element: ElementTree.Element, name: str) -> str | None:
    child = _child(element, name)
    if child is None or child.text is None:
        return None
    return child.text.strip() or None


def parse_sbom_xml(document: str | bytes) -> SbomReport:
    """Parse CycloneDX XML, namespace-agnostically, into the JSON report shape."""

    try:
        root = ElementTree.fromstring(document)
    except ElementTree.ParseError as error:
        raise SbomError(f"invalid CycloneDX XML: {error}") from error
    if _local(root.tag) != "bom":
        raise SbomError("XML document is not a CycloneDX bom")
    container = _child(root, "components")
    entries = _children(container, "component") if container is not None else []
    if not entries:
        raise SbomError("CycloneDX XML has no components")

    flat: list[ElementTree.Element] = []
    stack = list(entries)
    while stack:
        entry = stack.pop()
        flat.append(entry)
        nested = _child(entry, "components")
        if nested is not None:
            stack.extend(_children(nested, "component"))

    components, skipped = _canonical_components(
        (
            _text(entry, "name") or entry.get("bom-ref") or "<unnamed>",
            (_text(entry, "purl"),),
        )
        for entry in flat
    )
    if not components:
        raise SbomError("CycloneDX XML has no usable purl components")
    metadata = _child(root, "metadata")
    product = _child(metadata, "component") if metadata is not None else None
    product_id = (_text(product, "name") if product is not None else None) or "cyclonedx:unnamed"
    release_id = (_text(product, "version") if product is not None else None) or _auto_release_id(components)
    return SbomReport(ProductRelease(product_id, release_id, components), skipped, "cyclonedx")


def load_sbom(
    path: str | Path, max_skipped_ratio: Fraction | None = None
) -> SbomReport:
    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise SbomError(f"cannot read SBOM {path}: {error}") from error
    if target.suffix.lower() == ".xml" or text.lstrip().startswith("<"):
        report = parse_sbom_xml(text)
        if max_skipped_ratio is not None and report.skipped_ratio > max_skipped_ratio:
            raise SbomError(
                f"skipped ratio {report.skipped_ratio} exceeds the allowed {max_skipped_ratio}"
            )
        return report
    try:
        document = json.loads(text)
    except json.JSONDecodeError as error:
        raise SbomError(f"cannot read SBOM {path}: {error}") from error
    return parse_sbom(document, max_skipped_ratio)
