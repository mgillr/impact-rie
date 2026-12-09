# impact-rie

Revocation impact for regulated software and model interoperability scopes.

`impact` is a single-run, offline CLI: give it SBOMs, advisories and VEX evidence, and it
reports which product releases are **affected**, **unaffected with evidence**, or **unknown**
for every advisory. When an advisory is withdrawn or a VEX claim changes, it recomputes only
the affected cone and emits a receipt recording exactly what was revalidated and what was
reused. A verifier re-executes the receipt from the bundled inputs.

It does not claim that a product is secure, that a VEX claim is honest, or that an SBOM is
complete.

## Why regulated scopes

In regulated distributed systems one component change can snowball across releases, product
versions, sites and derived artifacts, while vulnerability-handling and reporting duties
require a timely, evidence-backed answer. The open-source core keeps the decision
reproducible and auditable; an always-on hosted layer can add continuous feed monitoring,
retained receipts and organisation-wide evidence.

## Quickstart

```bash
impact scan --sbom sbom.json --advisories osv.json --vex vendor.openvex.json --out bundle.json
impact verify bundle.json
impact diff bundle-before.json bundle.json
```

`scan` reports `affected`, `unaffected` and `unknown` per release. `verify` re-executes the
bundle instead of trusting its hash. `diff` revalidates only the changed cone and refuses a
result that differs from full re-execution.

## Status

Research prototype with a complete offline CLI path: domain model, SBOM/advisory/VEX
ingestion, impact classification, cone revalidation, receipts and real-corpus CLI tests. See
`docs/CLI.md` for measured latency and limits. No always-on hosted service exists yet.

## Development

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e '.[dev]'
.venv/bin/pytest
```
