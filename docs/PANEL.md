# Historical simulated expert-panel review

> **Historical snapshot.** The findings, severity labels, and “not yet true” statements
> below record status at the time of this simulated review. Subsequent implementation
> tranches addressed a number of them; this document is not a current defect register.
> The reviewers were simulated roles, not customers or interview participants.

**Method note.** Five role-based reviewers (product security, medtech QA/RA, hospital data custodian/DPO, independent verifier, SRE/maintainer) reviewed the architecture and code. These are **simulated expert reviews, not interviews with real end users**. They establish technical and documentary gaps; they establish no market demand. The findings below describe status at the time, not the current implementation.

## Converged findings

| # | Gap | Severity | Raised by | Disposition |
|---|---|---|---|---|
| 1 | Purl identity not percent-decoded; npm scopes invisible; Maven `group:artifact` never matches OSV | Critical | PS, VF | L01 |
| 2 | Purl-keyed VEX never reconciled (products matched only by product/release key) | High | PS, VF | L01 |
| 3 | Status is not a total partition; no coverage count, so "unaffected" is unevidenced | High | VF | L01 |
| 4 | VEX precedence sorts timestamps as strings; mixed offsets can pick the older statement | High | VF | L01 |
| 5 | Receipts prove internal consistency, not that inputs are the supplier's; no provenance section, no out-of-band pin | Critical | VF | L02 |
| 6 | `EvidenceBundle.from_dict` does not re-canonicalise, contradicting the digest claim | High | VF | L02 |
| 7 | `impact diff` compares against the stored report without verifying either bundle | Medium | VF | L02 |
| 8 | Nested CycloneDX components ignored; skipped components never printed or persisted | Critical | PS | L03 |
| 9 | Poll loop dies on the first transient error; no retry/backoff, signal handling, lock or busy timeout | Critical | SRE | L04 |
| 10 | Watch store keyed only by snapshot digest; restart recomputes everything and can duplicate receipts; no retention | High | SRE | L04 |
| 11 | No observability, heartbeat or alerting for the always-on service | High | SRE | L04 |
| 12 | OSV pagination ignored, so a snapshot can assert completeness while missing pages | High | SRE | L05 |
| 13 | No CLI policy exit code, severity model or SARIF/CSAF output | Critical | PS | Deferred: needs a severity source and format design |
| 14 | No tenant isolation, consent/purpose records, confidential receipt profile, retention or threat model in the hosted layer | Critical | DC | Deferred: hosted layer requires auth, tenancy and a privacy threat model |
| 15 | No IEC 62304 classification, SOUP register, requirement traceability or submission-grade verification records | Critical | QA | Deferred: regulatory process, not a code fix |
| 16 | No CI, LICENSE, SECURITY, CHANGELOG or lockfile; signing test imports `cryptography` unconditionally | High | SRE, PS, QA | L06 |
| 17 | Proofline evidence is untracked, its recorded tree field is not a git tree, and latency numbers have no committed bench script | High | VF, QA | Partly external to this repo: record the limitation; commit a bench script in L05 |
| 18 | Feed transport unauthenticated; snapshots unsigned; no response size cap | High | DC, SRE | L05 (size cap); signing of feeds is out of scope |

## What the panel agrees is strong

- Deterministic receipts with independent re-execution.
- Conservative `unknown` matching rather than guessed matches.
- Causal revocation with late-descendant exclusion.
- Explicit documentation of non-claims.

## What the panel agrees is not yet true

- That the system is a deployable, tenant-safe, regulator-ready product.
- That a receipt proves input completeness or supplier honesty.
- That `unaffected` is fully evidenced.
- That the daemon is operable unattended.
- That market demand exists. That requires real interviews.

## Corrective tranche

- **L01** identity, VEX product matching, total status partition and instant-ordered VEX.
- **L02** input provenance, canonical bundle loading and verified diff.
- **L03** SBOM completeness and explicit skipped evidence.
- **L04** resilient observable watch daemon and content-keyed durable store.
- **L05** OSV pagination, response cap and a committed benchmark script.
- **L06** project governance files and conditional crypto tests.

Items 13, 14 and 15 remain open by design: they require product, hosting and regulatory processes beyond this reference implementation.
