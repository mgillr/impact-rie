# Work breakdown structure

The business model is open-core: a single-run, offline CLI that is free to distribute and
verify, plus an always-on hosted service for continuous revalidation and retained evidence.

## 1. Foundation
- 1.1 Canonical JSON, SHA-256 commitments, versioned policy constants.
- 1.2 Domain records: `Purl`, `Component`, `ProductRelease`, `Advisory`, `AffectedPackage`,
  `VersionRange`, `VexStatement`.
- 1.3 Strict validation and deterministic serialisation.

## 2. Ingestion
- 2.1 CycloneDX JSON SBOM.
- 2.2 SPDX 2.3 JSON SBOM.
- 2.3 OSV advisory records (offline fixture and opt-in live API).
- 2.4 OpenVEX statements.

## 3. Impact engine
- 3.1 Package URL canonicalisation and ecosystem mapping.
- 3.2 Conservative version comparison with explicit `unknown`.
- 3.3 Advisory-to-component matching.
- 3.4 VEX reconciliation and the affected/unaffected/unknown status algebra.
- 3.5 Revocation cone and incremental revalidated/reused accounting.

## 4. Assurance
- 4.1 Canonical evidence bundle.
- 4.2 Receipt issue.
- 4.3 Independent receipt verification.

## 5. Interfaces
- 5.1 CLI: `scan`, `verify`, `diff`.
- 5.2 Documentation and limits.

## 6. Validation
- 6.1 Public-data corpus replay.
- 6.2 Adversarial and boundary tests.
- 6.3 Definition of done and residual limits.

## Proofline task mapping

| Task | WBS | Requirement |
|---|---|---|
| I01 | 1.1–1.3 | Canonical domain model |
| I02 | 2.1–2.2 | SBOM ingestion |
| I03 | 2.3–2.4 | Advisory and VEX ingestion |
| I04 | 3.1–3.5 | Impact and revalidation engine |
| I05 | 4.1–4.3 | Evidence bundle and receipts |
| I06 | 5.1–5.2, 6.1–6.3 | CLI, corpus validation and DOD |
