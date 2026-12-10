# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from impact_rie.model import Advisory, AffectedPackage, ProductRelease, Purl, VersionRange
from impact_rie.receipt import ReceiptError, make_bundle, verify_bundle
from impact_rie.signing import (
    KeyRegistry,
    SignedReceipt,
    SigningError,
    verify_signed_bundle,
)

KEY = Ed25519PrivateKey.generate()
REGISTRY = KeyRegistry().register("site-0", KEY.public_key())
BUNDLE = make_bundle(
    [ProductRelease("product-a", "1.0.0", frozenset({Purl.parse("pkg:pypi/django@4.2.1")}))],
    [Advisory("GHSA-1", (), (AffectedPackage("PyPI", "django", ranges=(VersionRange("0", fixed="4.2.2"),)),))],
)


def test_sign_and_verify_round_trip():
    signed = SignedReceipt.sign(BUNDLE.receipt, "site-0", KEY)
    assert signed.verify(REGISTRY) == BUNDLE.receipt
    assert SignedReceipt.from_dict(signed.to_dict()) == signed
    assert SignedReceipt.sign(BUNDLE.receipt, "site-0", KEY) == signed  # Ed25519 is deterministic


def test_tampering_and_unknown_keys_fail_closed():
    signed = SignedReceipt.sign(BUNDLE.receipt, "site-0", KEY)
    flipped = replace(signed, signature=bytes([signed.signature[0] ^ 1]) + signed.signature[1:])
    with pytest.raises(SigningError, match="signature"):
        flipped.verify(REGISTRY)
    with pytest.raises(SigningError, match="unknown signer"):
        signed.verify(KeyRegistry())
    with pytest.raises(SigningError, match="context"):
        SignedReceipt.sign(BUNDLE.receipt, "", KEY)
    forged_receipt = replace(BUNDLE.receipt, findings_digest="0" * 64)
    with pytest.raises(SigningError, match="signature"):
        replace(signed, receipt=forged_receipt).verify(REGISTRY)


def test_signature_proves_origin_not_model_correctness():
    wrong = replace(BUNDLE.receipt, findings_digest="0" * 64)
    signed_wrong = SignedReceipt.sign(wrong, "site-0", KEY)
    assert signed_wrong.verify(REGISTRY) == wrong  # the signature is valid
    with pytest.raises(ReceiptError, match="does not match"):
        verify_signed_bundle(signed_wrong, REGISTRY, BUNDLE)

    signed_ok = SignedReceipt.sign(BUNDLE.receipt, "site-0", KEY)
    assert verify_signed_bundle(signed_ok, REGISTRY, BUNDLE) is True


def test_registry_is_immutable_and_refuses_duplicates():
    extended = REGISTRY.register("site-1", Ed25519PrivateKey.generate().public_key())
    assert len(extended._keys) == 2 and len(REGISTRY._keys) == 1
    with pytest.raises(ValueError, match="already registered"):
        REGISTRY.register("site-0", KEY.public_key())


def test_bundle_still_verifies_independently():
    assert verify_bundle(BUNDLE)
