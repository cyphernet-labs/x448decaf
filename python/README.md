# `x448decaf` for Python

Python bindings for **X448-Decaf (`x448decaf-v1`)** — a prime-order, cofactor-free Elliptic Curve Diffie-Hellman (ECDH) key exchange library built on RFC 9496 **Decaf448** (`decaf448`) and **SHAKE256**.

Built with [PyO3](https://pyo3.rs) and [Maturin](https://www.maturin.rs) (`abi3-py39`, `#![forbid(unsafe_code)]`) on top of the `x448decaf` Rust crate and freestanding Zig `libx448decaf` core, interoperating directly with `decaf448.SecretKey`, `decaf448.PublicKey`, and `decaf448.Tweak`, and shipping PEP 561 `.pyi` type annotations.

## Quick Example

```python
import os
from decaf448 import Tweak
from x448decaf import KeyPair, derive_key, exchange

# Derive validated key pairs from 112 uniform bytes (RFC 9496 §5.4)
alice = KeyPair.from_bytes_wide(os.urandom(112))
bob = KeyPair.from_bytes_wide(os.urandom(112))

# Symmetric role-free 32-byte key exchange (accepts decaf448.SecretKey / PublicKey)
shared_ab = alice.exchange(bob.public_key(), b"session-v1")
shared_ba = exchange(bob.secret_key(), alice.public_key(), b"session-v1")
assert shared_ab == shared_ba

# Arbitrary-length SHAKE256 key derivation (output length bound into transcript)
key_64 = derive_key(alice.secret_key(), bob.public_key(), 64, b"session-v1")
assert key_64[:32] != bytes(shared_ab)

# Homomorphic additive key tweaking interoperability
tweak = Tweak.from_bytes_wide(os.urandom(112))
alice_tw = alice.tweak_add(tweak)
alice_pk_tw = alice.public_key().tweak_add(tweak)
assert alice_tw.exchange(bob.public_key(), b"tweaked") == bob.exchange(alice_pk_tw, b"tweaked")

# Explicitly wipe secrets in memory when done
shared_ab.zeroize()
shared_ba.zeroize()
alice_tw.zeroize()
alice.zeroize()
bob.zeroize()
```

## Building & Testing

Requires Python `3.9+`, Rust `1.85+`, Zig `0.17.1`, and `uv` / `maturin` (with `decaf448` installed from `../deps/decaf448/python`):

```sh
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python pytest

# Build wheels cleanly (keeps ../deps/decaf448 working tree untouched)
uv tool run maturin build -m ../deps/decaf448/python/Cargo.toml -i .venv/bin/python -o dist
uv tool run maturin build -m Cargo.toml -i .venv/bin/python -o dist
uv pip install --python .venv/bin/python --find-links dist --reinstall dist/x448decaf-*.whl

.venv/bin/pytest tests -v
```
