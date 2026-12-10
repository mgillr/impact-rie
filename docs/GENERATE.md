# Local SBOM generation

## Commands

```bash
impact sbom --requirements requirements.txt --out sbom.json
impact sbom --installed --out env-sbom.json
```

## Behaviour

- Requirement lines are reduced to `name==version`; comments, environment markers and extras are stripped.
- Unpinned lines (`flask`, `numpy>=1.26`) are reported in `skipped` and never assigned a guessed version.
- Components are sorted by lower-case name then version, so reordered inputs give identical documents.
- `--installed` reads `importlib.metadata.distributions()` and emits every distribution with a name and version (including `impact-rie` itself).
- Output is CycloneDX 1.6 JSON with PyPI package URLs, directly consumable by `impact scan`.

## Limits

- Python only. Container images, JVM, Go and npm need their native generators (Syft, Trivy, `go version -m`, `npm ls`).
- Installed metadata reflects the environment, not a lockfile or the shipped artifact.
- No licences, hashes, dependency edges or build provenance are emitted yet.
