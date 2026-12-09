# Domain model

## Records

| Record | Meaning | Key invariants |
|---|---|---|
| `Purl` | Package URL identity of one component version | Lowercase type, non-empty name/version, sorted unique qualifiers, version required |
| `Component` | A purl in a release with a role | Identity must be a `Purl` |
| `ProductRelease` | One shippable release and its component set | Non-empty IDs and component set; components are a `frozenset` |
| `VersionRange` | OSV-style introduced/fixed/last-affected events | At least one bound; not both `fixed` and `last_affected` |
| `AffectedPackage` | Ecosystem package plus explicit versions or ranges | At least versions or ranges |
| `Advisory` | Vulnerability record with identifiers and affected packages | Non-empty ID and affected list; aliases normalised uppercase, sorted, excluding the primary ID |
| `VexStatement` | Product-specific exploitability assertion | Status in the closed VEX set; `not_affected` needs a justification |

All records are frozen dataclasses: hashable, immutable and validated at construction.

## Commitments

`canonical_json` sorts keys, removes whitespace, emits ASCII and refuses non-finite numbers. `commitment` is its SHA-256. Equal semantic inputs therefore have equal bytes and digests on every platform.

## Deliberate limits

- The purl subset has no subpath and performs no percent-decoding; such inputs are refused or kept literally rather than guessed.
- `Purl` captures identity only. Version ordering and range matching belong to the impact engine, which must return `unknown` where comparison is not defensible.
- Ecosystem names map only for the supported purl types; anything else is explicitly `None`.
- The model makes no statement about whether an advisory or VEX claim is true.
