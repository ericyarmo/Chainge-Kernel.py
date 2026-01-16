"""
Receipt - Immutable, signed attestation

A receipt is an immutable, signed attestation with 4 semantic fields:
- author: Who created this (Ed25519 public key)
- schema: How to interpret the payload (URI, ASCII only)
- refs: Causal references to other receipts (sorted, no duplicates)
- payload: The actual content (opaque bytes, <= 64KB)
"""

from typing import List, Tuple

from .constants import MAX_SCHEMA_LEN, MAX_REFS, MAX_PAYLOAD_LEN
from .errors import (
    SchemaTooLongError,
    SchemaNotAsciiError,
    TooManyRefsError,
    RefsDuplicateError,
    RefsNotSortedError,
    PayloadTooLargeError,
)
from .cbor import canonical_content, canonical_receipt, sign_message, decode_receipt
from .crypto import (
    Author,
    Signature,
    Keypair,
    ReceiptId,
    sha256,
    compute_receipt_id,
    hash_to_cid,
)


def _is_ascii(s: str) -> bool:
    """Check if string contains only ASCII characters."""
    return all(ord(c) < 128 for c in s)


def _normalize_refs(refs: List[ReceiptId]) -> List[ReceiptId]:
    """Sort refs and check for duplicates."""
    if len(refs) <= 1:
        return list(refs)

    sorted_refs = sorted(refs)

    # Check for duplicates (adjacent after sort)
    for i in range(1, len(sorted_refs)):
        if sorted_refs[i] == sorted_refs[i - 1]:
            raise RefsDuplicateError()

    return sorted_refs


def _validate_refs_sorted(refs: List[ReceiptId]) -> None:
    """Validate that refs are sorted with no duplicates."""
    if len(refs) <= 1:
        return

    for i in range(1, len(refs)):
        if refs[i] < refs[i - 1]:
            raise RefsNotSortedError()
        if refs[i] == refs[i - 1]:
            raise RefsDuplicateError()


class Receipt:
    """
    Receipt: immutable, signed attestation.

    Create receipts using Receipt.create() and decode using Receipt.from_bytes().
    """

    __slots__ = ("_author", "_schema", "_refs", "_payload", "_signature")

    def __init__(
        self,
        author: Author,
        schema: str,
        refs: List[ReceiptId],
        payload: bytes,
        signature: Signature,
    ):
        """
        Private constructor. Use Receipt.create() or Receipt.from_bytes() instead.
        """
        self._author = author
        self._schema = schema
        self._refs = tuple(refs)  # Make immutable
        self._payload = bytes(payload)  # Make immutable copy
        self._signature = signature

    @classmethod
    def create(
        cls,
        keypair: Keypair,
        schema: str,
        refs: List[ReceiptId],
        payload: bytes,
    ) -> "Receipt":
        """
        Create and sign a new receipt.

        Refs are automatically sorted. Duplicate refs are rejected.

        Args:
            keypair: Ed25519 keypair for signing
            schema: Schema URI (ASCII only, max 256 bytes)
            refs: References to other receipts (will be sorted)
            payload: Payload bytes (max 64KB)

        Returns:
            A signed Receipt

        Raises:
            SchemaTooLongError: If schema exceeds 256 bytes
            SchemaNotAsciiError: If schema contains non-ASCII characters
            TooManyRefsError: If more than 128 refs
            RefsDuplicateError: If duplicate refs
            PayloadTooLargeError: If payload exceeds 64KB
        """
        # Validate schema
        schema_bytes = schema.encode("utf-8")
        if len(schema_bytes) > MAX_SCHEMA_LEN:
            raise SchemaTooLongError(len(schema_bytes))
        if not _is_ascii(schema):
            raise SchemaNotAsciiError()

        # Validate refs count
        if len(refs) > MAX_REFS:
            raise TooManyRefsError(len(refs))

        # Normalize refs: sort and reject duplicates
        sorted_refs = _normalize_refs(refs)

        # Validate payload
        if len(payload) > MAX_PAYLOAD_LEN:
            raise PayloadTooLargeError(len(payload))

        author = keypair.author

        # Build canonical content and sign
        content_bytes = canonical_content(
            author.bytes,
            schema,
            [r.bytes for r in sorted_refs],
            payload,
        )

        sign_msg = sign_message(content_bytes)
        signature = keypair.sign(sign_msg)

        return cls(author, schema, sorted_refs, payload, signature)

    @classmethod
    def from_bytes(cls, data: bytes) -> "Receipt":
        """
        Decode from canonical CBOR bytes.

        Validates signature and refs ordering.

        Args:
            data: CBOR-encoded receipt bytes

        Returns:
            Decoded and verified Receipt

        Raises:
            DecodingError: If CBOR parsing fails
            MalformedReceiptError: If structure is invalid
            InvalidSignatureError: If signature is invalid
            SchemaNotAsciiError: If schema is non-ASCII
            RefsNotSortedError: If refs are not sorted
            RefsDuplicateError: If duplicate refs
        """
        author_bytes, schema, ref_bytes_list, payload, sig_bytes = decode_receipt(data)

        # Validate schema is ASCII
        if not _is_ascii(schema):
            raise SchemaNotAsciiError()

        # Convert refs
        refs = [ReceiptId(rb) for rb in ref_bytes_list]

        # Validate refs are sorted and unique
        _validate_refs_sorted(refs)

        author = Author(author_bytes)
        signature = Signature(sig_bytes)

        receipt = cls(author, schema, refs, payload, signature)

        # Verify signature on decode
        receipt.verify()

        return receipt

    @property
    def author(self) -> Author:
        """The author's public key (who signed this)."""
        return self._author

    @property
    def schema(self) -> str:
        """Schema URI (how to interpret the payload)."""
        return self._schema

    @property
    def refs(self) -> Tuple[ReceiptId, ...]:
        """Causal references to other receipts (sorted, no duplicates)."""
        return self._refs

    @property
    def payload(self) -> bytes:
        """The payload (opaque to the kernel)."""
        return self._payload

    @property
    def signature(self) -> Signature:
        """Ed25519 signature over canonical content with domain separation."""
        return self._signature

    def id(self) -> ReceiptId:
        """Compute the receipt ID (content-addressed SHA-256 hash with domain separation)."""
        return compute_receipt_id(self.to_bytes())

    def cid(self) -> str:
        """Compute the CIDv1 for IPFS interoperability."""
        receipt_bytes = self.to_bytes()
        hash_bytes = sha256(receipt_bytes)
        return hash_to_cid(hash_bytes)

    def verify(self) -> None:
        """
        Verify the signature with domain separation.

        Raises:
            InvalidSignatureError: If signature is invalid
        """
        content_bytes = canonical_content(
            self._author.bytes,
            self._schema,
            [r.bytes for r in self._refs],
            self._payload,
        )
        sign_msg = sign_message(content_bytes)
        self._author.verify(sign_msg, self._signature.bytes)

    def to_bytes(self) -> bytes:
        """Encode to canonical CBOR bytes."""
        return canonical_receipt(
            self._author.bytes,
            self._schema,
            [r.bytes for r in self._refs],
            self._payload,
            self._signature.bytes,
        )

    def references(self, receipt_id: ReceiptId) -> bool:
        """Check if this receipt references another."""
        return receipt_id in self._refs

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Receipt):
            return NotImplemented
        return self.id() == other.id()

    def __hash__(self) -> int:
        return hash(self.id())

    def __repr__(self) -> str:
        return f"Receipt(id={self.id().hex[:16]}..., schema={self._schema!r})"
