"""
Constants for the Chainge Kernel.
"""

# Domain separation prefixes
SIGN_DOMAIN = b"chainge/receipt-sig/v1"  # 22 bytes
ID_DOMAIN = b"chainge/receipt-id/v1"     # 21 bytes

# Size limits
MAX_SCHEMA_LEN = 256      # Maximum schema string length in bytes
MAX_REFS = 128            # Maximum number of refs
MAX_PAYLOAD_LEN = 65536   # Maximum payload size (64KB)

# Crypto sizes
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64
RECEIPT_ID_SIZE = 32
