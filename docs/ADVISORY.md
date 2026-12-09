# Advisory and VEX ingestion

## OSV

`parse_osv` accepts one OSV record and returns an `Advisory`.

- `id` is required; `aliases` are normalised by the model (uppercase, sorted, deduplicated, primary ID removed).
- `affected[].package.ecosystem` and `name` are required.
- `ECOSYSTEM` and `SEMVER` ranges are converted to `VersionRange` records by pairing `introduced` with the next `fixed` or `last_affected`.
- `GIT` ranges are dropped: commit hashes cannot be compared with package versions. `limit` events are ignored.
- An affected entry with neither versions nor comparable ranges is dropped.
- A record with no remaining affected package is refused.
- `withdrawn` makes the advisory explicitly withdrawn rather than deleting it, so a receipt can record the change.

## OpenVEX

`parse_openvex` accepts an OpenVEX document and returns `VexStatement` records.

- Each product becomes one statement; a statement with no products is the explicit wildcard `*`.
- Products are identified by `@id` or `identifiers.purl`.
- The statement timestamp inherits the document timestamp.
- A statement without `@id` gets a content-derived `openvex:<digest16>` identifier, so reordering the document cannot change it.
- `not_affected` without a justification is refused, as is any unknown status.

## Limits

- OSV ranges from distributions with non-standard version schemes may parse but cannot be reliably ordered; the engine must return `unknown` for them.
- OpenVEX `subcomponents`, hashes and document-level product inheritance beyond `@id`/purl are not ingested yet.
- Parsing establishes structure only; whether an advisory or VEX claim is correct is not established here.
