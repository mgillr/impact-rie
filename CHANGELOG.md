# Changelog

All notable changes are recorded here. This project follows semantic versioning for its CLI and receipt schemas.

## [Unreleased]

## [0.1.0] - 2026-12-10

### Added

- Canonical domain records, purl subset, canonical JSON and SHA-256 commitments.
- CycloneDX and SPDX 2.3 JSON ingestion with explicit skipped components and nested component walking.
- OSV and OpenVEX ingestion, conservative version matching, and an affected/unaffected/unknown status algebra.
- Cone revalidation with a test-proved equality to full recomputation.
- Evidence bundles, re-executable receipts and Ed25519-signed receipts.
- Durable SQLite operation and watch stores, asynchronous HTTP exchange, and a bounded OSV polling daemon.
- Multi-site inventory, OSV snapshots with transitive alias resolution, remediation plans with non-merging CI payloads.
- CLI commands: `scan`, `verify`, `diff`, `watch`, `receipts`.
- GitHub Action workflow with optional Syft-generated CycloneDX SBOMs, OSV queries, SARIF and re-executable evidence artifacts.
- Four pinned demo client manifests with Syft-generated SBOMs and OSV snapshots for real npm, PyPI, Maven and Go CVEs.
- Proofline-gated implementation tasks I01-I06, J01-J04, K01-K04, L01-L06.

### Fixed

- Go numeric semantic versions with a leading `v` now compare against OSV ecosystem ranges; unsupported pre-release forms remain `unknown`.
- Explicit fixed upper bounds now suppress findings at or beyond the fixed version even when the OSV `introduced` marker is a pre-release that cannot be compared.
- A valid empty OSV response now produces a verifiable zero-finding receipt rather than an execution error.

### Known limitations

- Exactness is proved in real arithmetic; float64 agreement is measured, not bitwise guaranteed.
- No privacy mechanism, tenant isolation, or hosted service.
- Matching is by package identity and version; it does not establish exploitability.
- CLI output counts advisory records; aliases can cause multiple records for one CVE, so finding counts are not unique-CVE counts.
- The product and market claims remain hypotheses until independent end-user evidence exists.
- PyPI publication is deferred until end-user value and the install/use path are confirmed.
