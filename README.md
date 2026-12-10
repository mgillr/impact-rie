# impact-rie

Withdrawal-aware impact revalidation and receipts for software and model interoperability scopes.

`impact` is a single-run, offline CLI: give it SBOMs, advisories and VEX evidence, and it
reports which product releases are **affected**, **unaffected with evidence**, or **unknown**
for every advisory. When an advisory is withdrawn or a VEX claim changes, it recomputes only
the affected cone and emits a receipt recording exactly what was revalidated and what was
reused. A verifier re-executes the receipt from the bundled inputs.

It does not claim that a product is secure, that a VEX claim is honest, or that an SBOM is
complete.

## Non-claims

- The CLI does not inspect source trees or discover vulnerabilities. The GitHub Action can
  invoke Syft to inventory supported manifests; advisory data comes from OSV.
- It does not prove that a signed statistic is honest, that an SBOM is complete, or that a VEX claim is correct.
- It does not provide privacy, secure aggregation or certified erasure.
- It does not make arbitrary neural-network training exactly retractable.
- There is no hosted, multi-tenant service; the paid always-on layer is a plan, not a product.
- No clinical efficacy or patient benefit is established.
- The overall composition’s scientific priority is unverified.

## Why regulated scopes

In regulated distributed systems one component change can snowball across releases, product
versions, sites and derived artifacts, while vulnerability-handling and reporting duties
require a timely, evidence-backed answer. The open-source core keeps the decision
reproducible and auditable; an always-on hosted layer can add continuous feed monitoring,
retained receipts and organisation-wide evidence.

## Quickstart

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e .
bash examples/quickstart/run.sh
```

`run.sh` scans a release, withdraws its advisory, shows the revalidated cone and verifies the
receipt:

```text
affected=1 unaffected=0 unknown=0
advisory GHSA-quickstart-1
revalidated=1
reused=0
VERIFIED receipt=...
```

The inputs (`sbom.json`, `advisories.json`, `withdrawn.json`) are in `examples/quickstart/`.
`scan` reports `affected`, `unaffected` and `unknown` per release; `diff` revalidates only the
changed cone and refuses a result that differs from full re-execution; `verify` re-executes the
bundle instead of trusting its hash.

For a Python environment that is already installed: `impact sbom --installed --out sbom.json`,
then `impact fetch-osv --sbom sbom.json --out advisories.json`, then
`impact scan --sbom sbom.json --advisories advisories.json --out bundle.json`.
`--installed` inventories the active Python environment, not a project lockfile or shipped
artifact. For repository source, use a native SBOM generator such as Syft, or omit the `sbom`
input in the GitHub Action and let it generate one from the checked-out workspace. See
[`docs/GITHUB.md`](docs/GITHUB.md) for the workflow and its limits.

`scan` is report-only by default; pass `--fail-on affected` (or a severity) to make it exit 1 on
a policy breach. The GitHub Action defaults to `affected`.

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
