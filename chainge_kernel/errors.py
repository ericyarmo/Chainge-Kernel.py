"""
Error types for the Chainge Kernel.
"""


class KernelError(Exception):
    """Base error class for Chainge Kernel errors."""
    pass


class SchemaTooLongError(KernelError):
    """Schema exceeds maximum length (256 bytes)."""

    def __init__(self, length: int):
        super().__init__(f"Schema too long: {length} bytes (max 256)")
        self.length = length


class SchemaNotAsciiError(KernelError):
    """Schema contains non-ASCII characters."""

    def __init__(self):
        super().__init__("Schema must contain only ASCII characters")


class TooManyRefsError(KernelError):
    """Too many refs (max 128)."""

    def __init__(self, count: int):
        super().__init__(f"Too many refs: {count} (max 128)")
        self.count = count


class RefsDuplicateError(KernelError):
    """Duplicate ref IDs."""

    def __init__(self):
        super().__init__("Duplicate ref IDs")


class RefsNotSortedError(KernelError):
    """Refs not in canonical sorted order."""

    def __init__(self):
        super().__init__("Refs not in canonical sorted order")


class PayloadTooLargeError(KernelError):
    """Payload exceeds maximum length (64KB)."""

    def __init__(self, length: int):
        super().__init__(f"Payload too large: {length} bytes (max 65536)")
        self.length = length


class InvalidSignatureError(KernelError):
    """Signature verification failed."""

    def __init__(self):
        super().__init__("Invalid signature")


class InvalidPublicKeyError(KernelError):
    """Malformed public key."""

    def __init__(self):
        super().__init__("Invalid public key")


class MalformedReceiptError(KernelError):
    """Invalid receipt structure."""

    def __init__(self, message: str = "Malformed receipt"):
        super().__init__(message)


class DecodingError(KernelError):
    """CBOR parsing failed."""

    def __init__(self, message: str = "Decoding failed"):
        super().__init__(message)
