# SPDX-FileCopyrightText: 2026 Ryan Gillespie / Optitransfer
# SPDX-License-Identifier: MIT

"""Ed25519 origin signatures for model receipts.

A signature answers *who issued this receipt*; it never answers *is the model
correct*. That second question stays with ``verify_bundle``'s re-execution.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .model import ValidationError, canonical_json
from .receipt import Receipt, ReceiptError, verify_bundle

SIGNING_DOMAIN = b"impact-receipt/1\x00"


class SigningError(ValidationError):
    """A signature, key or signed receipt fails closed."""


def _signed_bytes(receipt: Receipt, signer: str) -> bytes:
    return SIGNING_DOMAIN + canonical_json(
        {"receipt": receipt.to_dict(), "signer": signer}
    ).encode("ascii")


@dataclass(frozen=True)
class KeyRegistry:
    """Registered issuer keys; registration is the caller's trust root."""

    _keys: tuple[tuple[str, Ed25519PublicKey], ...] = ()

    def register(self, key_id: str, public_key: Ed25519PublicKey) -> "KeyRegistry":
        if not isinstance(key_id, str) or not key_id:
            raise ValueError("key id must be non-empty")
        if any(existing == key_id for existing, _ in self._keys):
            raise ValueError(f"key id {key_id!r} is already registered")
        if not isinstance(public_key, Ed25519PublicKey):
            raise ValueError("only Ed25519 public keys are accepted")
        return KeyRegistry(self._keys + ((key_id, public_key),))

    def public_key(self, key_id: str) -> Ed25519PublicKey:
        for existing, key in self._keys:
            if existing == key_id:
                return key
        raise SigningError(f"unknown signer: {key_id!r}")


@dataclass(frozen=True)
class SignedReceipt:
    receipt: Receipt
    signer: str
    signature: bytes

    @classmethod
    def sign(
        cls, receipt: Receipt, signer: str, private_key: Ed25519PrivateKey
    ) -> "SignedReceipt":
        if not isinstance(receipt, Receipt):
            raise SigningError("expected a Receipt")
        if not isinstance(signer, str) or not signer:
            raise SigningError("signer context must be a non-empty string")
        return cls(receipt, signer, private_key.sign(_signed_bytes(receipt, signer)))

    def verify(self, registry: KeyRegistry) -> Receipt:
        public_key = registry.public_key(self.signer)
        try:
            public_key.verify(self.signature, _signed_bytes(self.receipt, self.signer))
        except InvalidSignature as error:
            raise SigningError(f"signature verification failed for {self.signer}") from error
        return self.receipt

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt": self.receipt.to_dict(),
            "signature": self.signature.hex(),
            "signer": self.signer,
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> "SignedReceipt":
        try:
            return cls(
                Receipt.from_dict(document["receipt"]),
                document["signer"],
                bytes.fromhex(document["signature"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise SigningError(f"malformed signed receipt: {error}") from error


def verify_signed_bundle(
    signed: SignedReceipt, registry: KeyRegistry, bundle: Any
) -> bool:
    """Verify origin, then independently re-execute the bundle."""

    if not isinstance(signed, SignedReceipt):
        raise SigningError("expected a SignedReceipt")
    receipt = signed.verify(registry)
    if receipt != bundle.receipt:
        raise ReceiptError("signed receipt does not match the bundle receipt")
    return verify_bundle(bundle)
