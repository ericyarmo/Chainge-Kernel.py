"""
Cryptographic Primitives

Ed25519 signing and SHA-256 hashing using PyNaCl.
Produces deterministic signatures compatible with ed25519-dalek.
"""

import hashlib
import os
from typing import Optional

from nacl.signing import SigningKey, VerifyKey
from nacl.exceptions import BadSignatureError

from .constants import (
    ID_DOMAIN,
    PUBLIC_KEY_SIZE,
    SIGNATURE_SIZE,
    RECEIPT_ID_SIZE,
)
from .errors import InvalidPublicKeyError, InvalidSignatureError


def sha256(data: bytes) -> bytes:
    """Compute SHA-256 hash."""
    return hashlib.sha256(data).digest()


def bytes_to_hex(data: bytes) -> str:
    """Convert bytes to hex string."""
    return data.hex()


def hex_to_bytes(hex_str: str) -> bytes:
    """Convert hex string to bytes."""
    return bytes.fromhex(hex_str)


class ReceiptId:
    """32-byte content-addressed receipt identifier."""

    __slots__ = ("_bytes",)

    def __init__(self, data: bytes):
        if len(data) != RECEIPT_ID_SIZE:
            raise ValueError(f"ReceiptId must be {RECEIPT_ID_SIZE} bytes, got {len(data)}")
        self._bytes = bytes(data)

    @classmethod
    def from_hex(cls, hex_str: str) -> "ReceiptId":
        """Create from hex string."""
        return cls(hex_to_bytes(hex_str))

    @classmethod
    def zero(cls) -> "ReceiptId":
        """Create the zero ID."""
        return cls(bytes(RECEIPT_ID_SIZE))

    @property
    def bytes(self) -> bytes:
        """Get raw bytes."""
        return self._bytes

    @property
    def hex(self) -> str:
        """Get hex string."""
        return bytes_to_hex(self._bytes)

    def is_zero(self) -> bool:
        """Check if this is the zero ID."""
        return self._bytes == bytes(RECEIPT_ID_SIZE)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ReceiptId):
            return NotImplemented
        return self._bytes == other._bytes

    def __lt__(self, other: "ReceiptId") -> bool:
        return self._bytes < other._bytes

    def __hash__(self) -> int:
        return hash(self._bytes)

    def __repr__(self) -> str:
        return f"ReceiptId({self.hex[:16]}...)"


class Author:
    """32-byte Ed25519 public key."""

    __slots__ = ("_bytes", "_verify_key")

    def __init__(self, data: bytes):
        if len(data) != PUBLIC_KEY_SIZE:
            raise InvalidPublicKeyError()
        self._bytes = bytes(data)
        try:
            self._verify_key = VerifyKey(data)
        except Exception:
            raise InvalidPublicKeyError()

    @classmethod
    def from_hex(cls, hex_str: str) -> "Author":
        """Create from hex string."""
        return cls(hex_to_bytes(hex_str))

    @property
    def bytes(self) -> bytes:
        """Get raw bytes."""
        return self._bytes

    @property
    def hex(self) -> str:
        """Get hex string."""
        return bytes_to_hex(self._bytes)

    def verify(self, message: bytes, signature: bytes) -> None:
        """
        Verify a signature over a message.

        Raises InvalidSignatureError if verification fails.
        """
        if len(signature) != SIGNATURE_SIZE:
            raise InvalidSignatureError()
        try:
            self._verify_key.verify(message, signature)
        except BadSignatureError:
            raise InvalidSignatureError()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Author):
            return NotImplemented
        return self._bytes == other._bytes

    def __hash__(self) -> int:
        return hash(self._bytes)

    def __repr__(self) -> str:
        return f"Author({self.hex[:16]}...)"


class Signature:
    """64-byte Ed25519 signature."""

    __slots__ = ("_bytes",)

    def __init__(self, data: bytes):
        if len(data) != SIGNATURE_SIZE:
            raise InvalidSignatureError()
        self._bytes = bytes(data)

    @classmethod
    def from_hex(cls, hex_str: str) -> "Signature":
        """Create from hex string."""
        return cls(hex_to_bytes(hex_str))

    @property
    def bytes(self) -> bytes:
        """Get raw bytes."""
        return self._bytes

    @property
    def hex(self) -> str:
        """Get hex string."""
        return bytes_to_hex(self._bytes)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Signature):
            return NotImplemented
        return self._bytes == other._bytes

    def __hash__(self) -> int:
        return hash(self._bytes)

    def __repr__(self) -> str:
        return f"Signature({self.hex[:16]}...)"


class Keypair:
    """
    Ed25519 keypair for signing receipts.

    Uses PyNaCl which produces deterministic signatures
    compatible with ed25519-dalek (Rust) and other implementations.
    """

    __slots__ = ("_signing_key", "_author")

    def __init__(self, signing_key: SigningKey):
        self._signing_key = signing_key
        self._author = Author(bytes(signing_key.verify_key))

    @classmethod
    def generate(cls) -> "Keypair":
        """Generate a new random keypair."""
        return cls(SigningKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "Keypair":
        """
        Create from a 32-byte seed.

        This matches ed25519-dalek's SigningKey::from_bytes behavior.
        """
        if len(seed) != 32:
            raise ValueError("Seed must be 32 bytes")
        return cls(SigningKey(seed))

    @property
    def author(self) -> Author:
        """Get the public key (author)."""
        return self._author

    def sign(self, message: bytes) -> Signature:
        """
        Sign a message using Ed25519.

        Produces deterministic signatures matching RFC 8032.
        """
        signed = self._signing_key.sign(message)
        return Signature(signed.signature)


def compute_receipt_id(receipt_bytes: bytes) -> ReceiptId:
    """Compute receipt ID with domain separation."""
    to_hash = ID_DOMAIN + receipt_bytes
    return ReceiptId(sha256(to_hash))


def hash_to_cid(hash_bytes: bytes) -> str:
    """
    Convert a SHA-256 hash to CIDv1 (dag-cbor, base32lower).

    Format: `b` + base32lower(0x01 || 0x71 || 0x12 || 0x20 || hash)
    """
    cid_bytes = bytes([
        0x01,  # CIDv1
        0x71,  # dag-cbor codec
        0x12,  # sha2-256 multihash
        0x20,  # 32 bytes
    ]) + hash_bytes
    return "b" + _base32_encode(cid_bytes)


# Base32 encoding (RFC 4648, lowercase, no padding)
_BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"


def _base32_encode(data: bytes) -> str:
    """Encode data as lowercase base32 without padding."""
    result = []
    buffer = 0
    bits_in_buffer = 0

    for byte in data:
        buffer = (buffer << 8) | byte
        bits_in_buffer += 8

        while bits_in_buffer >= 5:
            bits_in_buffer -= 5
            index = (buffer >> bits_in_buffer) & 0x1F
            result.append(_BASE32_ALPHABET[index])

    if bits_in_buffer > 0:
        index = (buffer << (5 - bits_in_buffer)) & 0x1F
        result.append(_BASE32_ALPHABET[index])

    return "".join(result)
