"""
Chainge Kernel for Python

Cryptographic receipts for the Chainge protocol.
"""

from .constants import (
    SIGN_DOMAIN,
    ID_DOMAIN,
    MAX_SCHEMA_LEN,
    MAX_REFS,
    MAX_PAYLOAD_LEN,
)
from .errors import (
    KernelError,
    SchemaTooLongError,
    SchemaNotAsciiError,
    TooManyRefsError,
    RefsDuplicateError,
    RefsNotSortedError,
    PayloadTooLargeError,
    InvalidSignatureError,
    InvalidPublicKeyError,
    MalformedReceiptError,
    DecodingError,
)
from .crypto import (
    Author,
    Signature,
    ReceiptId,
    Keypair,
    sha256,
)
from .receipt import Receipt
from .cbor import canonical_content, sign_message

__version__ = "0.1.0"

__all__ = [
    # Constants
    "SIGN_DOMAIN",
    "ID_DOMAIN",
    "MAX_SCHEMA_LEN",
    "MAX_REFS",
    "MAX_PAYLOAD_LEN",
    # Errors
    "KernelError",
    "SchemaTooLongError",
    "SchemaNotAsciiError",
    "TooManyRefsError",
    "RefsDuplicateError",
    "RefsNotSortedError",
    "PayloadTooLargeError",
    "InvalidSignatureError",
    "InvalidPublicKeyError",
    "MalformedReceiptError",
    "DecodingError",
    # Crypto
    "Author",
    "Signature",
    "ReceiptId",
    "Keypair",
    "sha256",
    # Receipt
    "Receipt",
    # CBOR
    "canonical_content",
    "sign_message",
]
