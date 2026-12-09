# Dependency graph ingestion

`SbomReport` keeps the flat component inventory unchanged and adds:

- `dependencies`: canonical `(purl, sorted child purls)` edges;
- `unresolved_references`: declared references that map to no known purl.

## Sources

- **CycloneDX:** `dependencies[].ref` / `dependsOn` resolved through component `bom-ref` values (falling back to canonical purl). The metadata component may also be a graph node when it carries a purl.
- **SPDX 2.x:** `relationships` entries with `relationshipType: DEPENDS_ON`, resolved through package `SPDXID` values that have a purl external reference.

## Normalisation

Self-edges and duplicate targets are removed; sources and targets are sorted; cycles are preserved as declared. `transitive_dependencies(dependencies, roots)` performs a cycle-safe closure and returns every reachable purl.

## Limits

- Only declared edges are represented; an SBOM can omit transitive dependencies.
- A component without a purl cannot participate in the graph and is listed as unresolved when referenced.
- Reachability in the declared graph is not evidence that vulnerable code is actually executed.
- The impact engine still classifies by installed component set in this milestone; graph-aware impact is future work.
