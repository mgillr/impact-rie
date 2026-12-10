# Historical end-to-end audit and recommendations (after I01–I06)

> **Historical snapshot.** The gaps and recommendations below describe status at the time
> of the I01–I06 audit. They are not a current gap register: subsequent Proofline tranches
> changed the implementation substantially. For current launch setup and remaining external
> limitations, use `README.md`, `docs/GITHUB.md`, and `proofline status`.

## Verdict

The offline core is complete and gated: canonical model, SBOM/OSV/VEX ingestion, conservative
impact algebra, cone revalidation proved equal to full recompute, re-executable receipts and a
CLI validated on a real OSV record. It is not yet the always-on, multi-site service the product
thesis describes.

## Baseline gaps recorded at the time

| Area | Missing now | Consequence |
|---|---|---|
| Multi-site | Site/installation inventory, federated install grouping | Cannot show one revocation snowballing across sites |
| Feeds | OSV polling, snapshots, withdrawal detection | Evidence is only as fresh as a hand-supplied file |
| Identity | Alias index across CVE/GHSA/OSV | One flaw can be double-counted or missed |
| Always-on | Watch loop, retained receipt store | No continuous revalidation or history |
| Remediation | Upgrade proposals, CI payload | Analysis ends before action |
| Scale | Reverse index; compiled core | Revalidation still walks all releases |
| Origin | Signed receipts | Content is bound, issuer is not |
| Graph | Transitive dependency edges | Installed components are a flat set |
| Semantics | PEP 440/SemVer pre-releases | Many real versions stay `unknown` |
| Service security | Auth, tenancy, confidentiality | Hosted layer has no threat model |

## Recommendations, in order

1. Make the snowball representable: multi-site inventory with per-site receipts (J01).
2. Make evidence live and identity-aware: OSV snapshots plus a transitive alias index (J02).
3. Close the loop to action: deterministic remediation plans and CI payloads that never
   auto-merge (J03).
4. Make it continuous and fast: retained receipts in a watch service and an indexed cone with
   measured work counts (J04).
5. Only then revisit signed origin, transitive dependency graphs, full ecosystem version
   semantics and the hosted multi-tenant threat model.

The open-core split stays: the single-run CLI and receipt format are public and verifiable;
continuous monitoring, retained history and organisation-wide evidence are the paid layer.

## Non-claims

Advisory feeds can be wrong or withdrawn; VEX claims are assertions; a plan is not a safe patch;
indexing is not a proof of sublinear worst-case work; and no clinical claim is made.
