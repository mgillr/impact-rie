# SBOM ingestion

`parse_sbom` accepts CycloneDX JSON and SPDX 2.x JSON and returns one `ProductRelease` plus the list of components that had no usable package identity.

## CycloneDX

- Components come from the top-level `components` array, identified by `purl`.
- The product is `metadata.component.name` and its version; missing values fall back to `cyclonedx:unnamed` and `auto-<digest16>`.
- Entries without a valid versioned purl are reported, not silently dropped.
- The document is rejected if there are no components or none has a usable purl.

## SPDX 2.x

- Components come from `packages[].externalRefs` entries whose `referenceType` is `purl`.
- If `documentDescribes` names a package, that package is the product and is excluded from its own component set.
- Otherwise the document `name` is the product.
- Packages without a valid purl are reported.
- The document is rejected if there are no packages or none has a usable purl.

## Determinism

Purls are deduplicated in a `frozenset`; skipped identifiers are sorted; fallback release IDs are derived from a SHA-256 commitment of the sorted canonical purls. Reordering components therefore cannot change the release.

## Limits

- CycloneDX nested component trees, services, dependency graphs and licenses are not ingested in this milestone.
- SPDX `relationships` and `DEPENDS_ON` edges are not ingested; only the flat component inventory is.
- A purl identifies a package; it does not prove the component is actually present, or that the SBOM is complete.
