# Kernel (Python)

Cryptographic receipts for portable, verifiable memory.

## What It Is

A receipt is a signed attestation:

```python
@dataclass
class Receipt:
    author: bytes      # Ed25519 public key (32 bytes)
    schema: str        # Payload type identifier (≤256 bytes)
    refs: list[bytes]  # Links to other receipts (sorted, ≤128)
    payload: bytes     # Opaque content (≤64KB)
    signature: bytes   # Ed25519 signature (64 bytes)
```

Properties:
- **Signed** - Cryptographic proof of authorship
- **Immutable** - Content-addressed, can't be changed
- **Linkable** - Refs create DAGs (chains, merges, witnesses)
- **Portable** - Verify anywhere, no network required

## Install

```bash
pip install chainge-kernel
```

## Usage

```python
from chainge_kernel import Keypair, Receipt

# Create keypair
keypair = Keypair.generate()
# keypair = Keypair.from_seed(seed)  # deterministic

# Create receipt
receipt = Receipt.create(
    keypair,
    "example/v1",
    [],  # refs
    b"hello"
)

# Verify
receipt.verify()

# Serialize
data = receipt.to_bytes()
decoded = Receipt.from_bytes(data)

# Get IDs
receipt_id = receipt.id()  # 32-byte hash
cid = receipt.cid()        # IPFS CIDv1
```

## Encoding

DAG-CBOR with deterministic key ordering:
- Keys: `refs` < `author` < `schema` < `payload` < `signature`
- Refs sorted lexicographically, no duplicates

Domain separation:
- Signing: `sha256("chainge/receipt-sig/v1" || content_cbor)`
- Receipt ID: `sha256("chainge/receipt-id/v1" || receipt_cbor)`

## Test Vectors

`tests/golden_vectors.json` contains 10 vectors.

```bash
pytest
```

## Other Implementations

| Language | Repository |
|----------|------------|
| Rust | [github.com/ericyarmo/Chainge-Kernel](https://github.com/ericyarmo/Chainge-Kernel) |
| TypeScript | [github.com/ericyarmo/ChaingeKernelTS](https://github.com/ericyarmo/ChaingeKernelTS) |
| Swift | [github.com/ericyarmo/ChaingeKernelSwift](https://github.com/ericyarmo/ChaingeKernelSwift) |
| Go | [github.com/ericyarmo/ChaingeKernelGo](https://github.com/ericyarmo/ChaingeKernelGo) |
| Kotlin | [github.com/ericyarmo/ChaingeKernelKotlin](https://github.com/ericyarmo/ChaingeKernelKotlin) |
| Java | [github.com/ericyarmo/ChaingeKernelJava](https://github.com/ericyarmo/ChaingeKernelJava) |
| C# | [github.com/ericyarmo/ChaingeKernelCSharp](https://github.com/ericyarmo/ChaingeKernelCSharp) |
| JavaScript | [github.com/ericyarmo/ChaingeKernelJS](https://github.com/ericyarmo/ChaingeKernelJS) |
| R | [github.com/ericyarmo/ChaingeKernelR](https://github.com/ericyarmo/ChaingeKernelR) |

## License

MIT

## Contact

chaingestl@gmail.com
