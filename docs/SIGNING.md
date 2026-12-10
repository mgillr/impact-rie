# Signed receipts

## Purpose

A bundle receipt proves *what was computed*. A signature proves *who issued it*. They are deliberately separate:

```text
SignedReceipt.verify(registry)        -> origin only
verify_bundle(bundle)                 -> re-execution only
verify_signed_bundle(signed, ...)      -> both, in that order
```

## Format

The signed bytes are:

```text
"impact-receipt/1\0" || canonical_json({"receipt": receipt.to_dict(), "signer": signer})
```

Ed25519 is deterministic, so the same receipt and signer always produce the same signature bytes.

`KeyRegistry` is an immutable mapping from key IDs to Ed25519 public keys. Registering the same ID twice is refused. Verification of an unknown signer fails closed; there is no unsigned fallback.

## What it does not prove

- A valid signature over a wrong receipt still verifies as a signature. Only re-execution catches the wrong model.
- The registry is a trust root supplied by the operator; it does not establish that a key belongs to the named organization or supplier.
- Signing does not add confidentiality, erase data, or prove an SBOM complete.

## Dependency

Ed25519 comes from the optional `crypto` extra (`cryptography>=41`). The core CLI stays dependency-free.
