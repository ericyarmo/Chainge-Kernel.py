# Contributing to Chainge Kernel for Python

Thank you for your interest in contributing to the Chainge Kernel! This document provides guidelines for contributing to the Python implementation.

## Code of Conduct

Be respectful, inclusive, and constructive. We're building infrastructure for trust - let's embody that in our community.

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/YOUR_USERNAME/Chainge-Kernel.py.git`
3. Install development dependencies: `pip install -e ".[dev]"`
4. Create a branch: `git checkout -b feature/your-feature`
5. Make your changes
6. Run tests: `pytest`
7. Commit with clear messages
8. Push and open a Pull Request

## Development Setup

```bash
# Clone
git clone https://github.com/ericyarmo/Chainge-Kernel.py.git
cd Chainge-Kernel.py

# Install with dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run tests with coverage
pytest --cov=chainge_kernel
```

## Golden Vector Compatibility

**Critical**: All changes must maintain compatibility with the golden vector test suite. These vectors ensure byte-for-byte compatibility across all Chainge Kernel implementations (Rust, Swift, TypeScript, Go, etc.).

```bash
pytest tests/test_kernel.py::TestGoldenVectors
```

If golden tests fail, your changes break cross-platform compatibility and cannot be merged.

## What We're Looking For

### Good Contributions

- Bug fixes with test coverage
- Performance improvements (with benchmarks)
- Documentation improvements
- Additional test cases
- Type hint improvements

### Before Adding Features

The Chainge Kernel is intentionally minimal. Before proposing new features:

1. Check if other implementations have the feature
2. Open an issue to discuss the design
3. Consider if it belongs in application code instead

## Pull Request Guidelines

### PR Checklist

- [ ] All tests pass (`pytest`)
- [ ] Golden vector tests pass
- [ ] Code follows project conventions (PEP 8)
- [ ] Public APIs have docstrings
- [ ] Type hints are complete
- [ ] No unnecessary dependencies added
- [ ] Commit messages are clear and descriptive

### Commit Messages

```
feat: Add async signing support

- Add async version of sign method
- Update documentation
- Add async tests
```

Use prefixes: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `perf:`

## Code Style

- Follow PEP 8
- Use type hints for all public APIs
- Use meaningful variable names
- Document public APIs with docstrings
- Keep functions focused and testable
- Use `__slots__` for classes with many instances

## Testing

### Running Tests

```bash
# All tests
pytest

# Verbose mode
pytest -v

# With coverage
pytest --cov=chainge_kernel

# Specific test
pytest tests/test_kernel.py::TestGoldenVectors
```

### Writing Tests

```python
import pytest
from chainge_kernel import Receipt, Keypair

class TestYourFeature:
    def test_something(self):
        # Arrange
        keypair = Keypair.generate()

        # Act
        receipt = Receipt.create(
            keypair,
            "test/v1",
            [],
            b"test",
        )

        # Assert
        receipt.verify()  # Should not raise
```

## Security

If you discover a security vulnerability, please email security@chainge.io instead of opening a public issue.

## Questions?

- Open a GitHub Issue for bugs or feature discussions
- Check existing issues before creating new ones

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

---

Thank you for helping make Chainge Kernel better!
