# SBOM ingestion

`parse_sbom` accepts CycloneDX JSON and SPDX 2.x JSON and returns one `ProductRelease` plus the list of components that had no usable package identity.

## CycloneDX

- Components come from the top-level `components` array, identified by `purl`.
- The product is `metadata.component.name` and its version; missing values fall back to `cyclonedx:unnamed` and `auto-<digest16>`.
- Entries without a valid versioned purl are reported, not silently dropped.
- The document is rejected if there are no components or none has a usable purl.

## CycloneDX XML

`parse_sbom_xml` accepts CycloneDX XML with or without the namespace declaration. It reads the top-level and nested `<component>` elements, `<purl>`, `bom-ref`, and the `<metadata><component>` product. `load_sbom` dispatches on a `.xml` suffix or a leading `<`.

Not yet parsed from XML: `<dependencies>` edges, services, tools, and licenses.

## SPDX 2.x

- Components come from `packages[].externalRefs` entries whose `referenceType` is `purl`.
- If `documentDescribes` names a package, that package is the product and is excluded from its own component set.
- Otherwise the document `name` is the product.
- Packages without a valid purl are reported.
- The document is rejected if there are no packages or none has a usable purl.

## Determinism

Purls are deduplicated in a `frozenset`; skipped identifiers are sorted; fallback release IDs are derived from a SHA-256 commitment of the sorted canonical purls. Reordering components therefore cannot change the release.

## Completeness

Every nested CycloneDX `components` tree is walked (iteratively, so depth is bounded by the document rather than Python's recursion limit). A component without a usable purl is never silently dropped: it is listed in `skipped_components`.

`SbomReport.skipped_ratio` is the exact fraction

\[
\frac{|\text{skipped}|}{|\text{skipped}|+|\text{identified}|}.
\]

`parse_sbom(..., max_skipped_ratio=Fraction(1,4))` refuses a document above that bound, and `impact scan --max-skipped-ratio 1/4` fails closed with exit status 1. The CLI always prints the skipped count, ratio and identifiers.

## Limits

- CycloneDX services, compositions, tools and licence data are not ingested; dependency edges are handled separately (see `docs/GRAPH.md`).
- SPDX relationship types other than `DEPENDS_ON` are not ingested into the graph.
- A purl identifies a package; it does not prove the component is actually present, or that the SBOM is complete.
- A skipped ratio bounds *declared but unidentifiable* components, not components the SBOM never declared.
