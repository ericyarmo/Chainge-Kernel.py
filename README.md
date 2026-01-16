# Chainge Kernel for Python

[![PyPI version](https://img.shields.io/pypi/v/chainge-kernel.svg)](https://pypi.org/project/chainge-kernel/)
[![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

The official Python implementation of the Chainge Kernel - a cryptographic primitive for creating tamper-proof, content-addressed receipts.

## Overview

The Chainge Kernel provides a universal format for **cryptographic receipts** - signed attestations that form an auditable, content-addressed DAG (Directed Acyclic Graph). Each receipt contains:

| Field | Description |
|-------|-------------|
| **Author** | Ed25519 public key (32 bytes) - who signed this |
| **Schema** | URI string (ASCII, max 256 bytes) - how to interpret the payload |
| **Refs** | Array of receipt IDs - causal references to other receipts |
| **Payload** | Opaque bytes (max 64KB) - the actual content |
| **Signature** | Ed25519 signature (64 bytes) - cryptographic proof |

## Features

- **Deterministic** - Same inputs always produce identical outputs across all implementations
- **Content-addressed** - Receipt IDs are SHA-256 hashes with domain separation
- **IPFS-compatible** - CIDv1 generation for decentralized storage
- **Canonical encoding** - DAG-CBOR with deterministic key ordering
- **Cross-platform** - Byte-for-byte compatible with Rust, Swift, TypeScript, Go, Kotlin, and Java implementations
- **Type hints** - Full type annotations for better IDE support

## Installation

```bash
pip install chainge-kernel
```

Or install from source:

```bash
git clone https://github.com/ericyarmo/Chainge-Kernel.py.git
cd Chainge-Kernel.py
pip install -e .
```

## Quick Start

```python
from chainge_kernel import Receipt, Keypair, ReceiptId

# Generate a new keypair
keypair = Keypair.generate()
# Or from a 32-byte seed: keypair = Keypair.from_seed(seed_bytes)

# Create a receipt
receipt = Receipt.create(
    keypair,
    "example.attestation/v1",
    [],  # References to other receipts
    b"Hello, World!",
)

# Get the receipt ID (content-addressed hash)
print("Receipt ID:", receipt.id().hex)

# Get CID for IPFS
print("CID:", receipt.cid())

# Verify the signature
receipt.verify()  # Raises InvalidSignatureError if invalid

# Serialize to bytes
data = receipt.to_bytes()

# Deserialize and verify
decoded = Receipt.from_bytes(data)
```

## API Reference

### `Keypair`

Ed25519 keypair for signing receipts.

```python
# Generate random keypair
keypair = Keypair.generate()

# Create from 32-byte seed (deterministic)
keypair = Keypair.from_seed(seed_bytes)

# Get the public key
author = keypair.author

# Sign a message
signature = keypair.sign(message)
```

### `Receipt`

Immutable, signed attestation.

```python
# Create and sign
receipt = Receipt.create(keypair, schema, refs, payload)

# Properties
receipt.author      # Author (public key)
receipt.schema      # str
receipt.refs        # tuple[ReceiptId, ...] (sorted)
receipt.payload     # bytes
receipt.signature   # Signature

# Methods
receipt.id()        # ReceiptId - content-addressed hash
receipt.cid()       # str - CIDv1 for IPFS
receipt.verify()    # None - raises if invalid
receipt.to_bytes()  # bytes - canonical CBOR encoding

# Decode (validates signature)
receipt = Receipt.from_bytes(data)
```

### `ReceiptId`

32-byte content-addressed identifier.

```python
id = ReceiptId(bytes_data)
id = ReceiptId.from_hex("abcd...")
id.hex              # hex string
id.bytes            # bytes
ReceiptId.zero()    # all zeros
id == other         # equality check
id < other          # comparison for sorting
```

### `Author`

32-byte Ed25519 public key.

```python
author = Author(bytes_data)
author = Author.from_hex("abcd...")
author.hex          # hex string
author.bytes        # bytes
author.verify(message, signature)  # raises if invalid
```

## Error Types

```python
from chainge_kernel import (
    KernelError,         # Base error class
    SchemaTooLongError,  # Schema exceeds 256 bytes
    SchemaNotAsciiError, # Schema contains non-ASCII
    TooManyRefsError,    # More than 128 refs
    RefsDuplicateError,  # Duplicate ref IDs
    RefsNotSortedError,  # Refs not in canonical order (decode)
    PayloadTooLargeError,# Payload exceeds 64KB
    InvalidSignatureError,# Signature verification failed
    InvalidPublicKeyError,# Malformed public key
    MalformedReceiptError,# CBOR structure invalid
    DecodingError,       # CBOR parsing failed
)
```

## Canonical Format

Receipts use DAG-CBOR encoding with deterministic key ordering:

```
Receipt = {
    "refs": [bytes],      // Sorted array of 32-byte IDs
    "author": bytes,      // 32-byte public key
    "schema": text,       // ASCII string
    "payload": bytes,     // Opaque data
    "signature": bytes    // 64-byte Ed25519 signature
}
```

Keys are ordered by their CBOR-encoded byte representation (RFC 8949).

### Domain Separation

- **Signing**: `Ed25519Sign("chainge/receipt-sig/v1" || content_cbor)`
- **Receipt ID**: `SHA256("chainge/receipt-id/v1" || receipt_cbor)`

## Cross-Platform Compatibility

This implementation passes the official Chainge Kernel golden vector test suite, ensuring byte-for-byte compatibility with:

- [Chainge-Kernel.TS](https://github.com/ericyarmo/Chainge-Kernel.TS) - TypeScript/JavaScript
- [Chainge-Kernel.Swift](https://github.com/ericyarmo/Chainge-Kernel.Swift) - Swift/iOS/macOS
- [Chainge-Kernel.golang](https://github.com/ericyarmo/Chainge-Kernel.golang) - Go
- [Chainge-Kernel.Rust](https://github.com/chainge/kernel-rust) - Rust
- [Chainge-Kernel.Kotlin](https://github.com/chainge/kernel-kotlin) - Kotlin/Android
- [Chainge-Kernel.Java](https://github.com/chainge/kernel-java) - Java

## Use Cases

- **Supply Chain** - Track goods with signed attestations at each handoff
- **IoT Sensors** - Tamper-proof sensor readings with causal ordering
- **Digital Signatures** - Countersigning, multi-party agreements
- **Audit Logs** - Immutable, verifiable event sequences
- **Decentralized Identity** - Self-sovereign credential issuance

## Requirements

- Python 3.9+
- PyNaCl >= 1.5.0

## Running Tests

```bash
pip install -e ".[dev]"
pytest
```

The test suite includes:
- Unit tests for all public APIs
- Golden vector tests (10 vectors) for cross-platform compatibility

## License

MIT License - see [LICENSE](LICENSE) for details.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

---

**Part of the Chainge Kernel family** - Universal cryptographic receipts for every platform.
