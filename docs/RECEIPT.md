# Evidence bundles and receipts

## Bundle

An `EvidenceBundle` holds the canonically ordered normalised inputs (releases, advisories, VEX), the impact report computed from them, the policy and engine versions, and a `Receipt`. It serialises to canonical JSON (`impact-bundle/1`) and round-trips exactly.

## Provenance and input pinning

A bundle may carry canonical `provenance` pairs (for example SBOM file digests, OSV snapshot source/time/digest and VEX document digests). They are part of `inputs_digest`, so they cannot be altered after issue without failing verification. `impact verify bundle.json --expect-inputs <digest>` compares the receipt against a digest obtained out of band, which is what turns self-consistency into a check against the supplier's real inputs.

Loading is strict: releases, advisories, VEX statements and provenance must already be in canonical order, otherwise `from_dict` refuses the bundle rather than silently reordering it.

`impact diff` verifies both bundles before comparing, so a tampered endpoint is an error, not a plausible delta.

## Receipt

A receipt commits to:

- `inputs_digest`: SHA-256 over the canonical inputs, provenance, policy and engine versions;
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
- A bundle requires at least one release, but may contain zero advisories when the supplied
  feed/query returned no records. That produces zero release-advisory pairs and makes no
  claim that a release is unaffected or secure. If advisories were omitted rather than
  absent from the queried feed, the receipt alone cannot establish feed completeness; use
  independently committed inventory and feed provenance.
- The receipt is not a signature. Origin requires a separate authenticated envelope.
