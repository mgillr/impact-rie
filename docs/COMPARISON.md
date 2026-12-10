# How this differs from adjacent tools

This is not a ranking, and it does not claim that other tools are worse. They answer different questions, and many are complementary.

| Tool | What it does | What differs here |
|---|---|---|
| **Grype** | Scans images/filesystems/SBOMs and reports known vulnerabilities. | `impact` starts from an advisory or withdrawal you already know about and computes which releases are in its cone, with a re-executable receipt. It does not discover vulnerabilities. |
| **Trivy** | Broad scanner: SBOM generation, CVEs, misconfiguration, secrets. | Much larger discovery surface; `impact` is deliberately narrow: retained-set impact and evidence accounting after a change. |
| **Dependency-Track** | Server-based SBOM portfolio analysis with impact analysis across projects and VEX management. | The closest single system. It is a platform with a database and UI; `impact` is an offline CLI whose output is deterministic and re-executable, and it records exactly what was revalidated versus reused. It does not claim a better vulnerability database. |
| **OpenVEX tooling (e.g. vexctl)** | Authors, merges and applies VEX statements. | `impact` consumes OpenVEX, maps purl-keyed products, records the supplier justification, and treats a VEX claim as an assertion to weigh, never as ground truth. |
| **OSV-Scanner** | Finds vulnerabilities from lockfiles using OSV. | `impact` consumes OSV data and SBOM evidence, and reasons about what changes when an advisory is withdrawn or corrected. |
| **Provenance/attestation tools (in-toto, Sigstore)** | Establish who built what. | `impact` receipts help here, but they are not a substitute for build provenance; signature proves origin, re-execution proves the computation. |

## The specific behaviour

Given the same SBOMs, advisories and VEX documents, every replica computes the same status for every release, and after a change it recomputes only the cone that can have changed, proving the result equal to a full recomputation. The receipt commits to inputs, trainer specification and outcomes so a third party can re-execute it.

## What is not different

- The vulnerability data: `impact` consumes OSV; it does not create it.
- The SBOM formats: CycloneDX and SPDX are standards, not ours.
- The VEX semantics: OpenVEX and CISA’s statuses are prior art.
- The CRDT and incremental-view-maintenance foundations: prior art.

## When not to use it

If you want to discover vulnerabilities, generate SBOMs at scale, run a hosted dashboard or manage a whole portfolio with a UI, use a scanner or platform instead. If you need to audit what a withdrawal changed and prove it later, that is the narrow case this targets.
