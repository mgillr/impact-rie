# impact-rie

Withdrawal-aware impact revalidation and replayable evidence for software and model supply chains.

`impact-rie` answers a narrow question: **when an advisory, VEX claim, or inventory changes, which releases need to be reconsidered, and what evidence supports the result?**

It starts from an existing SBOM and advisory feed, plus optional VEX evidence. It classifies matching release/advisory pairs as **affected**, **unknown**, or **unaffected with evidence**. When evidence changes, it recomputes the affected cone and emits a receipt that another user can re-execute.

It complements vulnerability scanners and portfolio systems. It does not replace component discovery, vulnerability research, or a supplier's security judgment.

## Try it locally

The included demo is a small, **illustrative** withdrawal scenario, not a real CVE:

```bash
uv sync --locked
uv run bash examples/quickstart/run.sh
```

If you prefer pip, clone the repository, create/activate a virtual environment,
then run `pip install -e .` before the demo. This is a source install; the package
is not yet published on PyPI.

It scans a release, withdraws a sample advisory, shows the revalidated cone, and verifies the receipt. Expected output includes:

```text
affected=1 unaffected=0 unknown=0
revalidated=1
reused=0
VERIFIED receipt=...
```

For your own Python environment:

```bash
impact sbom --installed --out sbom.json
impact fetch-osv --sbom sbom.json --out advisories.json
impact scan --sbom sbom.json --advisories advisories.json --out bundle.json
impact verify bundle.json
```

`impact sbom --installed` inventories the **active Python environment**, not a project lockfile or shipped artifact. For other ecosystems, generate a CycloneDX or SPDX SBOM with Syft or your existing build tooling. The GitHub Action can generate a source SBOM automatically.

## Use it in GitHub Actions

Add checkout first, then use the Action without an `sbom` input. It will generate a CycloneDX SBOM from the checked-out repository, query OSV, run the policy, and upload an evidence artifact:

```yaml
name: impact

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  impact:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: mgillr/impact-rie@d1b1bd1819f821eea7cdaac4d4dc7724d5afb366
        with:
          fail-on: affected
          # Avoid SARIF uploads on pull requests; fork tokens cannot write them.
          upload-sarif: ${{ github.event.repository.private == false && github.event_name != 'pull_request' }}
```

The reference is pinned to a full commit SHA. To use your own SBOM, set `sbom: path/to/sbom.json`. SARIF upload requires `security-events: write` and a repository where code scanning is available. The evidence artifact contains the SBOM, advisory data, SARIF, bundle, and scan log; treat it as repository metadata.

See [`docs/GITHUB.md`](docs/GITHUB.md) for permissions, fork behavior, scheduled monitoring, and the trust boundary.

## Case study: reproducible CVE demo (not a customer case)

The `npm-lodash` demo uses a package manifest with lodash **4.17.20**. The pinned Syft Action creates its SBOM; a live OSV query returns the advisory for **CVE-2021-23337** along with other lodash advisories. The scan classifies the vulnerable package as affected, applies the policy, and produces a receipt that verifies. The run also reports one unidentifiable `package-lock.json` file component as skipped; that is visible evidence, not silently discarded package data.

The captured SBOM and OSV snapshots are under [`examples/client-projects/npm-lodash/`](examples/client-projects/npm-lodash/). The manual [`client-cve-smoke` workflow](.github/workflows/client-cve-smoke.yml) repeats the live path for npm/lodash, Python/Django, Maven/Log4j, or Go/x/net. These are deliberately vulnerable demo inputs, not customer deployments or recommended dependencies.

## Where it fits

Common use cases:

- **Release maintenance:** identify which product releases may be affected when an advisory is corrected or withdrawn.
- **Supplier evidence review:** combine an SBOM with VEX claims while keeping supplier assertions explicit.
- **Multiple products or sites:** revalidate the changed cone instead of rebuilding every result from scratch.
- **CI policy gates:** fail a run on affected or unknown findings and retain the evidence bundle for review.

## Non-claims

- A receipt proves that the bundled, normalized inputs reproduce the recorded computation. It does not prove that the SBOM is complete, the OSV feed is correct, or a VEX claim is honest.
- Findings and counts are **per advisory record**, not per unique CVE. One CVE may have several GHSA, PYSEC, or GO records; aliases are retained for traceability.
- No finding is not automatically an `unaffected` verdict. `unaffected` requires explicit evidence such as a withdrawal or applicable VEX claim.
- SBOM generation inventories supported source manifests; it does not prove the contents of a deployed artifact or discover vulnerabilities beyond the advisory sources queried.
- No hosted, multi-tenant service or commercial SLA is currently provided. No safety, regulatory, or business outcome is established.
- PyPI publication is intentionally deferred until independent end users confirm the product's value and install/use path.

## Project status and contribution

This is an early-stage open-source CLI and GitHub Action. It has local conformance/client suites and same-repository GitHub workflow tests, but no independently owned customer-repository validation or real user-demand evidence yet. Do not treat simulated review panels as customer interviews.

The project is MIT-licensed. See [`LICENSE`](LICENSE), [`CONTRIBUTING.md`](CONTRIBUTING.md), and [`SUPPORT.md`](SUPPORT.md). For the design, comparison with adjacent tools, and measured limits, see [`docs/README.md`](docs/README.md).

Development:

```bash
uv sync --locked --all-extras
uv run pytest
```
