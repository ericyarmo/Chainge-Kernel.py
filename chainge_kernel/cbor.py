"""
DAG-CBOR Canonical Encoder/Decoder

Implements RFC 8949 canonical CBOR encoding with deterministic key ordering.
Keys are sorted by their CBOR-encoded byte representation.
"""

from typing import List, Tuple
from .constants import SIGN_DOMAIN, RECEIPT_ID_SIZE, PUBLIC_KEY_SIZE, SIGNATURE_SIZE
from .errors import DecodingError, MalformedReceiptError

# CBOR major types
MAJOR_UNSIGNED = 0
MAJOR_BYTES = 2
MAJOR_TEXT = 3
MAJOR_ARRAY = 4
MAJOR_MAP = 5


def _encode_uint(major: int, n: int) -> bytes:
    """Encode an unsigned integer with the given major type."""
    mt = major << 5

    if n < 24:
        return bytes([mt | n])
    elif n <= 0xFF:
        return bytes([mt | 24, n])
    elif n <= 0xFFFF:
        return bytes([mt | 25, (n >> 8) & 0xFF, n & 0xFF])
    elif n <= 0xFFFFFFFF:
        return bytes([
            mt | 26,
            (n >> 24) & 0xFF,
            (n >> 16) & 0xFF,
            (n >> 8) & 0xFF,
            n & 0xFF,
        ])
    else:
        return bytes([
            mt | 27,
            (n >> 56) & 0xFF,
            (n >> 48) & 0xFF,
            (n >> 40) & 0xFF,
            (n >> 32) & 0xFF,
            (n >> 24) & 0xFF,
            (n >> 16) & 0xFF,
            (n >> 8) & 0xFF,
            n & 0xFF,
        ])


def _encode_bytes(data: bytes) -> bytes:
    """Encode a byte string."""
    return _encode_uint(MAJOR_BYTES, len(data)) + data


def _encode_text(text: str) -> bytes:
    """Encode a text string."""
    utf8 = text.encode("utf-8")
    return _encode_uint(MAJOR_TEXT, len(utf8)) + utf8


def _encode_array_header(count: int) -> bytes:
    """Encode an array header."""
    return _encode_uint(MAJOR_ARRAY, count)


def _encode_map_header(count: int) -> bytes:
    """Encode a map header."""
    return _encode_uint(MAJOR_MAP, count)


def canonical_content(
    author: bytes,
    schema: str,
    refs: List[bytes],
    payload: bytes,
) -> bytes:
    """
    Encode receipt content to canonical CBOR bytes (for signing).

    Keys are sorted by CBOR-encoded bytes (RFC 8949 canonical):
    "refs" (4) < "author" (6) < "schema" (6, 's' > 'a') < "payload" (7)
    """
    parts = []

    # Map with 4 entries
    parts.append(_encode_map_header(4))

    # Key order: refs, author, schema, payload (sorted by CBOR-encoded key bytes)

    # refs
    parts.append(_encode_text("refs"))
    parts.append(_encode_array_header(len(refs)))
    for ref in refs:
        parts.append(_encode_bytes(ref))

    # author
    parts.append(_encode_text("author"))
    parts.append(_encode_bytes(author))

    # schema
    parts.append(_encode_text("schema"))
    parts.append(_encode_text(schema))

    # payload
    parts.append(_encode_text("payload"))
    parts.append(_encode_bytes(payload))

    return b"".join(parts)


def sign_message(content_bytes: bytes) -> bytes:
    """
    Build the message to sign (with domain separation).

    Returns domain || content (Ed25519 does its own internal hashing).
    """
    return SIGN_DOMAIN + content_bytes


def canonical_receipt(
    author: bytes,
    schema: str,
    refs: List[bytes],
    payload: bytes,
    signature: bytes,
) -> bytes:
    """
    Encode full receipt to canonical CBOR bytes.

    Keys are sorted by CBOR-encoded bytes:
    "refs" (4) < "author" (6) < "schema" (6) < "payload" (7) < "signature" (9)
    """
    parts = []

    # Map with 5 entries
    parts.append(_encode_map_header(5))

    # Key order: refs, author, schema, payload, signature

    # refs
    parts.append(_encode_text("refs"))
    parts.append(_encode_array_header(len(refs)))
    for ref in refs:
        parts.append(_encode_bytes(ref))

    # author
    parts.append(_encode_text("author"))
    parts.append(_encode_bytes(author))

    # schema
    parts.append(_encode_text("schema"))
    parts.append(_encode_text(schema))

    # payload
    parts.append(_encode_text("payload"))
    parts.append(_encode_bytes(payload))

    # signature
    parts.append(_encode_text("signature"))
    parts.append(_encode_bytes(signature))

    return b"".join(parts)


# CBOR Decoding


class _DecodeState:
    """Mutable state for CBOR decoding."""

    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0

    def read_byte(self) -> int:
        if self.offset >= len(self.data):
            raise DecodingError("Unexpected end of input")
        byte = self.data[self.offset]
        self.offset += 1
        return byte

    def read_bytes(self, n: int) -> bytes:
        if self.offset + n > len(self.data):
            raise DecodingError("Unexpected end of input")
        result = self.data[self.offset : self.offset + n]
        self.offset += n
        return result


def _read_length(state: _DecodeState, additional_info: int) -> int:
    """Read length from CBOR encoding."""
    if additional_info < 24:
        return additional_info
    elif additional_info == 24:
        return state.read_byte()
    elif additional_info == 25:
        b = state.read_bytes(2)
        return (b[0] << 8) | b[1]
    elif additional_info == 26:
        b = state.read_bytes(4)
        return (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]
    elif additional_info == 27:
        b = state.read_bytes(8)
        return (
            (b[0] << 56)
            | (b[1] << 48)
            | (b[2] << 40)
            | (b[3] << 32)
            | (b[4] << 24)
            | (b[5] << 16)
            | (b[6] << 8)
            | b[7]
        )
    else:
        raise DecodingError(f"Unsupported length encoding: {additional_info}")


def _read_cbor_bytes(state: _DecodeState) -> bytes:
    """Read a CBOR byte string."""
    initial = state.read_byte()
    major_type = initial >> 5
    additional_info = initial & 0x1F

    if major_type != MAJOR_BYTES:
        raise DecodingError(f"Expected byte string, got major type {major_type}")

    length = _read_length(state, additional_info)
    return state.read_bytes(length)


def _read_cbor_text(state: _DecodeState) -> str:
    """Read a CBOR text string."""
    initial = state.read_byte()
    major_type = initial >> 5
    additional_info = initial & 0x1F

    if major_type != MAJOR_TEXT:
        raise DecodingError(f"Expected text string, got major type {major_type}")

    length = _read_length(state, additional_info)
    text_bytes = state.read_bytes(length)
    return text_bytes.decode("utf-8")


def _read_map_header(state: _DecodeState) -> int:
    """Read a CBOR map header."""
    initial = state.read_byte()
    major_type = initial >> 5
    additional_info = initial & 0x1F

    if major_type != MAJOR_MAP:
        raise MalformedReceiptError(f"Expected map, got major type {major_type}")

    return _read_length(state, additional_info)


def _read_array_header(state: _DecodeState) -> int:
    """Read a CBOR array header."""
    initial = state.read_byte()
    major_type = initial >> 5
    additional_info = initial & 0x1F

    if major_type != MAJOR_ARRAY:
        raise DecodingError(f"Expected array, got major type {major_type}")

    return _read_length(state, additional_info)


def decode_receipt(
    data: bytes,
) -> Tuple[bytes, str, List[bytes], bytes, bytes]:
    """
    Decode a receipt from canonical CBOR bytes.

    Returns (author, schema, refs, payload, signature).
    """
    state = _DecodeState(data)

    map_len = _read_map_header(state)
    if map_len != 5:
        raise MalformedReceiptError(f"Expected 5 fields, got {map_len}")

    author = None
    schema = None
    refs = None
    payload = None
    signature = None

    for _ in range(5):
        key = _read_cbor_text(state)

        if key == "author":
            author = _read_cbor_bytes(state)
        elif key == "schema":
            schema = _read_cbor_text(state)
        elif key == "refs":
            ref_count = _read_array_header(state)
            refs = []
            for _ in range(ref_count):
                ref_bytes = _read_cbor_bytes(state)
                if len(ref_bytes) != RECEIPT_ID_SIZE:
                    raise MalformedReceiptError("Ref must be 32 bytes")
                refs.append(ref_bytes)
        elif key == "payload":
            payload = _read_cbor_bytes(state)
        elif key == "signature":
            signature = _read_cbor_bytes(state)
        else:
            raise MalformedReceiptError(f"Unknown key: {key}")

    if author is None or len(author) != PUBLIC_KEY_SIZE:
        raise MalformedReceiptError("Invalid author")
    if schema is None:
        raise MalformedReceiptError("Missing schema")
    if refs is None:
        raise MalformedReceiptError("Missing refs")
    if payload is None:
        raise MalformedReceiptError("Missing payload")
    if signature is None or len(signature) != SIGNATURE_SIZE:
        raise MalformedReceiptError("Invalid signature")

    return author, schema, refs, payload, signature
