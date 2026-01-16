"""Tests for the Chainge Kernel."""

import json
import os
import pytest

from chainge_kernel import (
    Receipt,
    Keypair,
    ReceiptId,
    Author,
    Signature,
    sha256,
    canonical_content,
    sign_message,
    SIGN_DOMAIN,
    ID_DOMAIN,
    MAX_SCHEMA_LEN,
    MAX_REFS,
    MAX_PAYLOAD_LEN,
    SchemaTooLongError,
    SchemaNotAsciiError,
    TooManyRefsError,
    RefsDuplicateError,
    PayloadTooLargeError,
)


class TestBasicReceipt:
    """Basic receipt tests."""

    def test_create_and_verify(self):
        """Should create and verify a receipt."""
        keypair = Keypair.generate()
        receipt = Receipt.create(
            keypair,
            "test/v1",
            [],
            b"hello",
        )

        # Should not raise
        receipt.verify()

        assert receipt.author == keypair.author
        assert receipt.schema == "test/v1"
        assert len(receipt.refs) == 0
        assert receipt.payload == b"hello"

    def test_deterministic_ids(self):
        """Should produce deterministic IDs."""
        seed = bytes([0x42] * 32)
        keypair = Keypair.from_seed(seed)
        receipt = Receipt.create(
            keypair,
            "test/v1",
            [],
            b"hello",
        )

        id1 = receipt.id()
        id2 = receipt.id()
        assert id1 == id2

    def test_roundtrip(self):
        """Should roundtrip encode/decode."""
        keypair = Keypair.generate()
        ref = ReceiptId(bytes([0xAB] * 32))
        original = Receipt.create(
            keypair,
            "test/v1",
            [ref],
            b"hello world",
        )

        data = original.to_bytes()
        decoded = Receipt.from_bytes(data)

        assert original.id() == decoded.id()
        assert original.author == decoded.author
        assert original.schema == decoded.schema
        assert len(original.refs) == len(decoded.refs)
        assert original.payload == decoded.payload

    def test_auto_sort_refs(self):
        """Should auto-sort refs."""
        keypair = Keypair.generate()
        ref1 = ReceiptId(bytes([0xAA] * 32))
        ref2 = ReceiptId(bytes([0xBB] * 32))

        # Wrong order - should be auto-sorted
        receipt = Receipt.create(
            keypair,
            "test/v1",
            [ref2, ref1],
            b"payload",
        )

        # Verify refs are now sorted
        assert receipt.refs[0] == ref1
        assert receipt.refs[1] == ref2

    def test_reject_duplicate_refs(self):
        """Should reject duplicate refs."""
        keypair = Keypair.generate()
        ref1 = ReceiptId(bytes([0xAA] * 32))

        with pytest.raises(RefsDuplicateError):
            Receipt.create(
                keypair,
                "test/v1",
                [ref1, ref1],
                b"payload",
            )

    def test_reject_non_ascii_schema(self):
        """Should reject non-ASCII schema."""
        keypair = Keypair.generate()

        # ASCII schema should work
        Receipt.create(keypair, "test/v1", [], b"hello")

        # Non-ASCII schema must be rejected
        with pytest.raises(SchemaNotAsciiError):
            Receipt.create(keypair, "test/v1/😀", [], b"hello")

    def test_reject_schema_too_long(self):
        """Should reject schema that is too long."""
        keypair = Keypair.generate()
        long_schema = "x" * (MAX_SCHEMA_LEN + 1)

        with pytest.raises(SchemaTooLongError):
            Receipt.create(keypair, long_schema, [], b"")

    def test_reject_too_many_refs(self):
        """Should reject too many refs."""
        keypair = Keypair.generate()
        refs = [
            ReceiptId(bytes([i % 256, i // 256] + [0] * 30))
            for i in range(MAX_REFS + 1)
        ]

        with pytest.raises(TooManyRefsError):
            Receipt.create(keypair, "test/v1", refs, b"")

    def test_reject_payload_too_large(self):
        """Should reject payload that is too large."""
        keypair = Keypair.generate()
        payload = bytes(MAX_PAYLOAD_LEN + 1)

        with pytest.raises(PayloadTooLargeError):
            Receipt.create(keypair, "test/v1", [], payload)

    def test_cid_format(self):
        """Should generate valid CID format."""
        seed = bytes([0x42] * 32)
        keypair = Keypair.from_seed(seed)
        receipt = Receipt.create(
            keypair,
            "test/v1",
            [],
            b"hello",
        )

        cid = receipt.cid()

        # CID should start with 'b' (base32 multibase prefix)
        assert cid.startswith("b")
        # Should be lowercase
        assert cid == cid.lower()

    def test_domain_prefixes(self):
        """Should have correct domain prefixes."""
        assert SIGN_DOMAIN == b"chainge/receipt-sig/v1"
        assert len(SIGN_DOMAIN) == 22

        assert ID_DOMAIN == b"chainge/receipt-id/v1"
        assert len(ID_DOMAIN) == 21


class TestHexEncoding:
    """Hex encoding tests."""

    def test_roundtrip(self):
        """Should roundtrip hex encoding."""
        original = bytes([0x00, 0x01, 0x0F, 0x10, 0xFF])
        hex_str = original.hex()
        assert hex_str == "00010f10ff"

        decoded = bytes.fromhex(hex_str)
        assert decoded == original


class TestGoldenVectors:
    """Golden vector tests for cross-platform compatibility."""

    @pytest.fixture
    def vectors(self):
        """Load golden vectors."""
        vector_path = os.path.join(os.path.dirname(__file__), "golden_vectors.json")
        with open(vector_path, "r") as f:
            data = json.load(f)
        return data["vectors"]

    def test_has_10_vectors(self, vectors):
        """Should have 10 vectors."""
        assert len(vectors) == 10

    def test_all_golden_vectors(self, vectors):
        """Should pass all golden vectors."""
        for v in vectors:
            # Parse seed and create keypair
            seed = bytes.fromhex(v["author_seed"])
            keypair = Keypair.from_seed(seed)

            # Verify author matches
            assert keypair.author.hex == v["author_pk"], f"Vector {v['name']}: author mismatch"

            # Parse refs
            refs = [ReceiptId.from_hex(ref_hex) for ref_hex in v["refs"]]

            # Parse payload
            payload = bytes.fromhex(v["payload"])

            # Test canonical content
            content_bytes = canonical_content(
                keypair.author.bytes,
                v["schema"],
                [r.bytes for r in refs],
                payload,
            )
            assert content_bytes.hex() == v["content_bytes"], f"Vector {v['name']}: content_bytes mismatch"

            # Test signed message (pre-hash form)
            full_msg = sign_message(content_bytes)
            assert full_msg.hex() == v["signed_message"], f"Vector {v['name']}: signed_message mismatch"

            # Create receipt
            receipt = Receipt.create(keypair, v["schema"], refs, payload)

            # Test signature
            assert receipt.signature.hex == v["signature"], f"Vector {v['name']}: signature mismatch"

            # Test receipt bytes
            assert receipt.to_bytes().hex() == v["receipt_bytes"], f"Vector {v['name']}: receipt_bytes mismatch"

            # Test receipt ID
            assert receipt.id().hex == v["receipt_id"], f"Vector {v['name']}: receipt_id mismatch"

            # Test CID
            assert receipt.cid() == v["cid"], f"Vector {v['name']}: cid mismatch"

            # Test verification
            receipt.verify()  # Should not raise

            # Test roundtrip
            decoded = Receipt.from_bytes(receipt.to_bytes())
            assert decoded.id() == receipt.id(), f"Vector {v['name']}: roundtrip id mismatch"
