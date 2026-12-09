# Evidence bundles and receipts

## Bundle

An `EvidenceBundle` holds the canonically ordered normalised inputs (releases, advisories, VEX), the impact report computed from them, the policy and engine versions, and a `Receipt`. It serialises to canonical JSON (`impact-bundle/1`) and round-trips exactly.

## Receipt

A receipt commits to:

- `inputs_digest`: SHA-256 over the canonical inputs plus policy and engine versions;
- `per_release`: each release key with a digest of its findings;
- `findings_digest`: all findings in canonical order;
- the policy and engine versions.

`receipt.digest()` commits to the receipt itself. Reordering inputs cannot change it because bundles are canonically ordered before construction.

## Verification

`verify_bundle` does not trust the receipt. It:

1. checks the policy and engine versions against this build;
2. re-runs `impact` from the bundled inputs and requires the report to be exactly equal;
3. recomputes the receipt and requires every field to match.

It raises `ReceiptError` naming the first class of mismatch. A matching hash alone is never treated as proof.

## Limits

- The bundle proves what this engine concluded from the bundled inputs. It does not prove the SBOMs are complete, the advisories true, or the VEX claims honest.
- A bundle that omits a release or advisory is internally consistent but incomplete; completeness needs an independently obtained inventory or feed commitment.
- The receipt is not a signature. Origin requires a separate authenticated envelope.
