# Security policy

## Supported versions

The latest release on the main branch receives security fixes. This is a software supply-chain evidence tool, not a certification of product safety, regulatory compliance, or business outcomes.

## Reporting a vulnerability

Use GitHub’s private advisory channel at <https://github.com/mgillr/impact-rie/security/advisories/new>, or email **rgillespie83@icloud.com**, with a description, affected version or commit, reproduction, and impact. Do not open a public issue for an undisclosed vulnerability. The [support policy](SUPPORT.md) describes what is in scope. You will get an acknowledgement, a triage decision, and a disclosure timeline; the default target for a critical fix is 30 days.

## What this project does and does not protect

It provides deterministic receipts, conservative matching and causal revocation of declared contributions. It does **not** provide:

- confidentiality of bundles or receipts, which are plaintext;
- authenticated OSV transport or signed advisory feeds;
- differential privacy, secure aggregation, or certified erasure;
- a guarantee that signed statistics are honest (see `docs/RECEIPT.md`);
- tenant isolation, because no hosted multi-tenant service exists yet.

## Known residual risks

- Feed content is trusted only as far as the caller's snapshot; the digest proves content, not origin.
- Receipt signatures require an operator-supplied key registry; key-to-organisation binding is external.
- CI and the Action workflows pin third-party actions to full commit SHAs; see `docs/GITHUB.md`.
- The daemon's `--endpoint` can be pointed at any host; use a trusted HTTPS endpoint in operation.
