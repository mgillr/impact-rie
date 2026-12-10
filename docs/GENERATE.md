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

`impact sbom --installed` inventories the **current Python environment**. It is not a
lockfile parser and does not prove which packages are present in a built or deployed
artifact. Run it from the target environment, not an unrelated global environment.

The GitHub Action can generate an SBOM from the checked-out source when its `sbom` input is
omitted. It uses Syft pinned to a full commit SHA and accepts the generated CycloneDX JSON.
This is source/manifests inventory; it does not scan a container image or establish SBOM
completeness. Supply a trusted artifact SBOM when that is the question being evaluated.

## Limits

- Python only. Container images, JVM, Go and npm need their native generators (Syft, Trivy, `go version -m`, `npm ls`).
- No licences, hashes, dependency edges or build provenance are emitted yet.
