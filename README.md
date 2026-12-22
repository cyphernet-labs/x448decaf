# X448-Decaf (`x448decaf`)

*__NB: The library has not undergone a full independent audit yet; use it at your own risk.
It is strictly advised against using the library in any production system.__*

A minimal, human-auditable, prime-order Elliptic Curve Diffie-Hellman (ECDH) key exchange library implementing **`x448decaf-v1`** directly on top of RFC 9496 **Decaf448** ([`cyphernet-labs/decaf448.zig`](https://github.com/cyphernet-labs/decaf448.zig), tracked as a git submodule at `deps/decaf448`) and **SHAKE256**.

Ships nine language surfaces backed by a single auditable Zig core:

- **Pure Zig module (`x448decaf`)**: Freestanding Zig `0.17.1` module with zero C exports, reusing `decaf448.SecretKey`, `decaf448.PublicKey`, `decaf448.Tweak`, `decaf448.KeyPair`, `decaf448.orderPublicKeys`, `decaf448.wipeAligned`, and `decaf448.zeroize`.
- **Freestanding C static library (`libx448decaf.a` + `include/x448decaf.h`)**: Zero-`libc` C99/C11/C++ library exporting strictly 3 `x448decaf_*` symbols and reusing `decaf448_seckey_t` / `decaf448_pubkey_t` from `decaf448.h`.
- **`no_std` Rust crates (`rust/x448decaf-ffi` + `rust/x448decaf`)**: Safe `#![no_std]` wrapper (MSRV `1.85.0`, edition `2024`) reusing `decaf448::SecretKey`, `decaf448::PublicKey`, `decaf448::Tweak`, `decaf448::KeyPair`, zero-copy `as_ffi()` pointers, `ct_eq`, `ct_is_zero`, and `hex` helpers with `Drop` zeroization and redacted `Debug`.
- **Typed Python package (`python/` — `x448decaf`)**: Native `abi3-py39` PyO3 (`0.30`, `#![forbid(unsafe_code)]`) + Maturin extension with PEP 561 `.pyi` stubs, interoperating directly with `decaf448.SecretKey`, `decaf448.PublicKey`, `decaf448.Tweak`, `decaf448.KeyPair`, and `decaf448` constant-time utilities.
- **Go 1.24+ module (`go/` — `github.com/cyphernet-labs/x448decaf/go`)**: Idiomatic Go bindings sharing `decaf448.SecretKey`, `decaf448.PublicKey`, and `decaf448.Tweak` as identical Go type aliases, storing `SharedKey` off-heap in `decaf448.SecretBuffer`, with zero-Zig 6-platform static packaging.
- **Flutter & Dart package (`flutter/` — `package:x448decaf/x448decaf.dart`)**: Modern Dart 3.10+ `hooks` + `code_assets` (`@Native` leaf FFI) bindings sharing `package:decaf448/decaf448.dart` key types and off-heap `SecretPointer` zeroization across 12 mobile & desktop targets.
- **Swift 6 package (`swift/` — `import X448Decaf`)**: Safe, `Sendable` Swift 6 bindings with typed `throws(X448DecafError)`, `SecretBox` heap zeroization, `@_exported import Decaf448`, and 9-target `.artifactbundle` packaging.
- **Kotlin / JVM 22+ library (`kotlin/` — `io.cyphernet:x448decaf`)**: Zero-JNI Project Panama (`java.lang.foreign`) bindings sharing `io.cyphernet.decaf448` key types and off-heap `SecretSegment` arenas across 6 desktop/server JVM platforms.
- **JavaScript & TypeScript package (`js/` — `x448decaf`)**: Universal zero-import `wasm32-freestanding` ES module + `.d.ts` declarations sharing `decaf448` key classes and `decaf448/wasm`'s linear-memory `ScratchArena` across Node.js, Deno, Bun, Browsers, and Edge Workers.

### Scope

| In Scope | Out of Scope |
| --- | --- |
| Decaf448-native prime-order ECDH (`x448decaf-v1`) | Wire-compatible RFC 7748 Montgomery Curve448 X448 |
| Symmetric canonical transcript (`pk_lo \|\| pk_hi`) | Role-explicit (initiator/responder) KEM / HPKE framing |
| Domain-separated, length-framed SHAKE256 XOF KDF | Returning raw unhashed 56-byte DH shared points |
| Shared `decaf448` key types & homomorphic additive tweaking | Symmetric AEAD / ECIES, Noise handshakes, or signatures |
| Freestanding Zig, C, `no_std` Rust, Python, Go, Dart/Flutter, Swift, Kotlin, and JS/Wasm | OS RNG / entropy generation |

---

## Protocol Specification (`x448decaf-v1`)

Instead of cofactor-4 Montgomery X448 (which requires scalar clamping, twist-point considerations, and small-subgroup care), `x448decaf-v1` operates strictly inside the prime-order RFC 9496 Decaf448 group $\mathbb{G}$ of order:

$$\ell = 2^{446} - 13818066809895115352007386748515426880336692474882178609894547503885$$

### Inputs

- `sk`: canonical 56-byte little-endian secret scalar $x \in [1, \ell - 1]$.
- `peer_pk`: canonical 56-byte RFC 9496 Decaf448 encoding of a non-identity group element $Q \in \mathbb{G} \setminus \{\mathcal{I}\}$.
- `context`: optional arbitrary byte string (`context.len >= 0`) for application / protocol domain separation.
- `out_len`: requested derived key length in bytes (`out_len >= 1`; `32` bytes for default `exchange`).

### Derivation Steps

```text
1. x       <- Scalar.fromBytesCanonical(sk)
              Reject (InvalidSecretKey) if non-canonical (>= l) or x == 0.
2. Q       <- Element.decode(peer_pk)
              Reject (InvalidPublicKey) if RFC 9496 §5.3.1 decoding fails or Q == I.
3. pk_self <- Element.scalarMulBase(x).encode()
4. S       <- Q.scalarMul(x)
              Reject (IdentitySharedSecret) if S == I.
5. s_bytes <- S.encode()
6. (pk_lo, pk_hi) <- (pk_self, peer_pk) if pk_self <=_lex peer_pk else (peer_pk, pk_self)
              Unsigned byte-wise lexicographic comparison, computed branchlessly.
7. out[0..out_len] <- SHAKE256(
        "x448decaf-v1"            // 12 bytes (ASCII domain separation tag)
     || s_bytes                   // 56 bytes (canonical RFC 9496 encoding of S)
     || pk_lo                     // 56 bytes (lexicographically smaller public key)
     || pk_hi                     // 56 bytes (lexicographically larger public key)
     || u64_le(out_len)           //  8 bytes (requested output length, little-endian)
     || u64_le(context.len)       //  8 bytes (context byte length, little-endian)
     || context                   // context.len bytes
   )
8. Wipe x448decaf-owned secret stack temporaries (x, Element buffers, s_bytes,
   and the full Shake256 state including capacity and absorb/squeeze buffers).
```

### Protocol Properties

- **Role-free symmetry (commutativity)**: Because `(pk_lo, pk_hi)` sorts both canonical 56-byte public keys lexicographically and $x_A \cdot (x_B \cdot G) = x_B \cdot (x_A \cdot G)$, both peers execute the exact same call and derive identical bytes: `exchange(sk_A, pk_B, ctx) == exchange(sk_B, pk_A, ctx)`.
- **Self-DH well-defined**: Exchanging a secret key with its own public key (`pk_lo == pk_hi`) succeeds deterministically and derives the transcript for $S = (x^2 \bmod \ell) \cdot G$.
- **KDF-only output**: No public API in Zig, C, Rust, or Python returns raw `S.encode()` bytes.
- **Output-length separation**: Binding `u64_le(out_len)` into the SHAKE256 input guarantees that requesting different lengths yields cryptographically independent streams (e.g., `deriveKey(..., 32)` is never a prefix of `deriveKey(..., 64)`).
- **Injective framing**: All fixed-size fields precede `u64_le(out_len) || u64_le(context.len) || context`, preventing ambiguity between empty context `""` and NUL-byte contexts `"\x00"`.
- **Homomorphic additive tweaking compatibility**: Reusing `decaf448` key types means additive tweaking commutes cleanly with ECDH:
  `exchange(tweakAddSecret(sk_A, t), pk_B, ctx) == exchange(sk_B, tweakAddPublic(pk_A, t), ctx)`.

### Quick Reference Test Vector

Using RFC 9496 Appendix B.1 generator multiples (`sk_A = 2` -> `B[2]`, `sk_B = 3` -> `B[3]`, `S = 6 * G = B[6]`, `context = ""`, `out_len = 32`):

```text
derived_key (32 bytes, hex):
a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9
```

Additional cross-language vectors (64-byte context-bound output, self-DH `B[9]`, 200-byte multi-block context with 150-byte output, and 1/136/137-byte SHAKE256 rate boundaries) are verified identically across Zig, C, Rust, Python, Go, Flutter/Dart, Swift, Kotlin, and JavaScript/WebAssembly test suites.

---

## Architecture & Code Layout

```text
deps/decaf448/src/root.zig (pure Zig, 0 C exports)
    │
    ▼
src/x448.zig ──▶ src/root.zig ──▶ src/c_api.zig (libx448decaf, 3 C exports)
  (+ std.crypto.hash.sha3.Shake256)        │
                                           ├──▶ include/x448decaf.h (+ decaf448.h)
                                           ├──▶ rust/x448decaf-ffi ──▶ rust/x448decaf (#![no_std])
                                           ├──▶ python/  (PyO3 0.30 abi3-py39, bridges decaf448)
                                           ├──▶ go/      (Go 1.24+ cgo + 6-target static prebuilt)
                                           ├──▶ flutter/ (Dart 3.10+ code_assets + 12-target prebuilt)
                                           ├──▶ swift/   (Swift 6 SPM + 9-target .artifactbundle)
                                           ├──▶ kotlin/  (JDK 22+ Panama FFM + 6-target Maven JAR)
                                           └──▶ js/      (wasm32-freestanding ESM + TypeScript)
```

| File | Prod Lines | Prod SLOC* | Purpose |
| --- | ---: | ---: | --- |
| `src/x448.zig` | 394 | 223 | `x448decaf-v1` ECDH, SHAKE256 KDF, `KeyPair` (`decaf448.KeyPair` interop), full-state wiping |
| `src/root.zig` | 69 | 19 | Pure-Zig public re-exports + `decaf448` key types, `orderPublicKeys` & `zeroize` (zero C exports) |
| `src/c_api.zig` | 165 | 80 | 3 `callconv(.c)` exports, ABI layout checks, null & aliasing guards |
| `include/x448decaf.h` | 163 | 38 | Standalone freestanding C99/C11/C++ header including `"decaf448.h"` |
| **Total (`src/*.zig`)** | **628** | **322** | *(Plus 1,814 lines of inline Zig unit, vector, ABI parity, aliasing, and taint tests)* |

*\*Non-comment, non-blank production source lines (excluding inline `test` sections).*

### Zero Symbol Collisions

`src/root.zig` and `deps/decaf448/src/root.zig` both export **zero** C symbols. `libx448decaf.a` exports strictly `x448decaf_exchange`, `x448decaf_derive_key`, and `x448decaf_zeroize`, allowing applications and the Rust crates to link `libx448decaf.a` and `libdecaf448.a` side-by-side in the same binary with zero duplicate symbols.

---

## Submodule Setup & Toolchains

Clone with submodules initialized (`deps/decaf448` tracks `cyphernet-labs/decaf448.zig` `v0.2.0` pinned at `f6d9863b`):

```sh
git clone --recurse-submodules https://github.com/cyphernet-labs/x448decaf.git
# Or in an existing checkout:
git submodule update --init --recursive
```

Supported toolchains:
- **Zig**: `0.17.1` (`minimum_zig_version` in `build.zig.zon`)
- **Rust**: `1.85.0+` (edition `2024`, `#![no_std]` core)
- **Python**: `>= 3.9` (`abi3-py39`, PyO3 `0.30`, Maturin `>= 1.7`)

---

## Building, Testing & Usage

### Zig Module

```sh
# Build static C library and install headers into zig-out/
zig build -Doptimize=ReleaseFast
# Produces:
#   zig-out/lib/libx448decaf.a
#   zig-out/include/x448decaf.h
#   zig-out/include/decaf448.h

# Run all Zig core & C ABI header-parity / aliasing / taint tests
zig build test
zig build test -Doptimize=ReleaseSafe
zig build test -Doptimize=ReleaseFast

# Run native performance benchmarks
zig build bench -Doptimize=ReleaseFast

# Verify freestanding ARM Cortex-M4 cross-compilation (zero libc)
zig build check-embedded -Doptimize=ReleaseFast
zig build check-embedded -Doptimize=ReleaseSmall

# Trace-check constant-time execution under QEMU across 18 bare-metal configs
zig build ct-check
```

Usage in Zig (reusing `decaf448` key types and additive tweaking):

```zig
const decaf448 = @import("decaf448");
const x448decaf = @import("x448decaf");

pub fn example(seed_a: [112]u8, seed_b: [112]u8, tweak: decaf448.Tweak) !void {
    var alice = try x448decaf.KeyPair.fromSeedWide(seed_a);
    defer alice.zeroize();
    var bob = try x448decaf.KeyPair.fromSeedWide(seed_b);
    defer bob.zeroize();

    // Symmetric 32-byte key exchange
    var shared_ab = try alice.exchange(bob.public_key, "session-v1");
    defer x448decaf.zeroize(&shared_ab);
    var shared_ba = try x448decaf.exchange(bob.secret_key, alice.public_key, "session-v1");
    defer x448decaf.zeroize(&shared_ba);

    // Arbitrary-length SHAKE256 derivation (>= 1 byte)
    var key_material: [64]u8 = undefined;
    defer x448decaf.zeroize(&key_material);
    try alice.deriveKey(bob.public_key, "session-v1", &key_material);

    // Homomorphic additive key tweaking interoperability
    var alice_tw = try alice.tweakAdd(tweak);
    defer alice_tw.zeroize();
    const alice_pk_tw = try decaf448.tweakAddPublic(alice.public_key, tweak);
    var tweaked_ab = try alice_tw.exchange(bob.public_key, "tweaked");
    defer x448decaf.zeroize(&tweaked_ab);
    var tweaked_ba = try bob.exchange(alice_pk_tw, "tweaked");
    defer x448decaf.zeroize(&tweaked_ba);
}
```

### C / C++ Static Library

`zig build` installs `zig-out/lib/libx448decaf.a` alongside both `zig-out/include/x448decaf.h` and its companion `zig-out/include/decaf448.h`. Link `-lx448decaf` (and `-ldecaf448` if calling `decaf448_*` key-derivation or tweaking functions); no `-lm` or `libc` runtime dependency is required.

```c
#include "x448decaf.h"

int session_key(
    x448decaf_shared_key_t *out_key,
    const decaf448_seckey_t *sk,
    const decaf448_pubkey_t *peer_pk
) {
    static const uint8_t ctx[] = "my-protocol-v1";
    return x448decaf_exchange(out_key, sk, peer_pk, ctx, sizeof(ctx) - 1);
}
```

#### C API Summary

- `int x448decaf_exchange(x448decaf_shared_key_t *out, const decaf448_seckey_t *sk, const decaf448_pubkey_t *peer_pk, const uint8_t *context, size_t context_len)` — derives a 32-byte `x448decaf_shared_key_t`.
- `int x448decaf_derive_key(uint8_t *out, size_t out_len, const decaf448_seckey_t *sk, const decaf448_pubkey_t *peer_pk, const uint8_t *context, size_t context_len)` — derives `out_len >= 1` bytes.
- `void x448decaf_zeroize(void *ptr, size_t len)` — compiler-barriered wipe (no-op on `NULL` or `len == 0`).

Status codes (`x448decaf_status_t`): `X448DECAF_OK (0)`, `X448DECAF_ERR_NULL_PTR (-1)`, `X448DECAF_ERR_INVALID_SECRET_KEY (-2)`, `X448DECAF_ERR_INVALID_PUBLIC_KEY (-3)`, `X448DECAF_ERR_INVALID_OUTPUT_LEN (-4)`, `X448DECAF_ERR_IDENTITY_SECRET (-5)`.

API contracts:
- `out`, `sk`, and `peer_pk` must be non-`NULL`; `context == NULL` is permitted **only** when `context_len == 0`.
- Inputs and the full transcript (including `context`) are absorbed into the stack SHAKE256 sponge before any byte is written to `out`, so arbitrary pointer aliasing (`out` overlapping `sk`, `peer_pk`, and/or `context`) is safe and error paths leave `out` completely untouched.

Verify strict freestanding header compliance:

```sh
zig cc  -std=c99   -ffreestanding -Izig-out/include -Wall -Wextra -Wpedantic -Werror -c -x c   zig-out/include/x448decaf.h -o /tmp/x448_hdr.o
zig cc  -std=c11   -ffreestanding -Izig-out/include -Wall -Wextra -Wpedantic -Werror -c -x c   zig-out/include/x448decaf.h -o /tmp/x448_hdr.o
zig c++ -std=c++11 -ffreestanding -Izig-out/include -Wall -Wextra -Wpedantic -Werror -c -x c++ zig-out/include/x448decaf.h -o /tmp/x448_hdr.o
rm -f /tmp/x448_hdr.o
```

### Rust Crates (`rust/x448decaf-ffi` & `rust/x448decaf`)

The `rust/` workspace provides `#![no_std]` raw bindings (`x448decaf-ffi`, `links = "x448decaf"`) and a safe idiomatic wrapper (`x448decaf`, `default = ["std"]`) that re-exports `decaf448::{self, PublicKey, SecretKey, Tweak}` directly and compiles without `std` or `alloc` under `--no-default-features`.

```rust
use x448decaf::{KeyPair, Tweak, derive_key, exchange, zeroize};

let alice = KeyPair::from_bytes_wide(&[7u8; 112])?;
let bob = KeyPair::from_bytes_wide(&[11u8; 112])?;

// Symmetric 32-byte SharedKey (auto-wiped on Drop, redacted Debug, constant-time Eq)
let shared_ab = alice.exchange(bob.public_key(), b"session-v1")?;
let shared_ba = exchange(bob.secret_key(), alice.public_key(), b"session-v1")?;
assert_eq!(shared_ab, shared_ba);

// Arbitrary-length derivation (caller buffer stays untouched on error)
let mut key_64 = [0u8; 64];
derive_key(alice.secret_key(), bob.public_key(), b"session-v1", &mut key_64)?;
zeroize(&mut key_64);

// Homomorphic additive key tweaking
let tweak = Tweak::from_bytes_wide(&[42u8; 112]);
let alice_tw = alice.tweak_add(&tweak)?;
let alice_pk_tw = alice.public_key().tweak_add(&tweak)?;
assert_eq!(
    alice_tw.exchange(bob.public_key(), b"tweaked")?,
    bob.exchange(&alice_pk_tw, b"tweaked")?,
);
```

Build and test the Rust workspace (set `X448DECAF_LIB_DIR` to link a prebuilt `libx448decaf.a` instead of invoking `zig build-lib`):

```sh
cargo test --manifest-path rust/Cargo.toml --workspace
cargo test --manifest-path rust/Cargo.toml --workspace --release
cargo check --manifest-path rust/Cargo.toml --workspace --no-default-features
```

### Python Package (`python/` — `x448decaf`)

The `python/` directory provides a typed `abi3-py39` PyO3 (`0.30`, `#![forbid(unsafe_code)]`) + Maturin extension with PEP 561 `.pyi` stubs. It bridges `decaf448.SecretKey`, `decaf448.PublicKey`, and `decaf448.Tweak` objects directly (also accepting canonical 56-byte `bytes`, `bytearray`, or `memoryview` buffers, while explicitly rejecting swapped key classes such as passing `PublicKey` as `sk` or `SecretKey` as `peer_pk` with `TypeError`).

Exception hierarchy at runtime:
- `X448DecafError` inherits from `decaf448.Decaf448Error` (which inherits from `ValueError`) and is raised for `x448decaf` protocol errors such as non-positive output lengths or identity shared points.
- Secret key, public key, and tweak validation failures raise `decaf448.InvalidSecretKeyError`, `decaf448.InvalidPublicKeyError`, and `decaf448.InvalidTweakError` respectively (sibling subclasses of `decaf448.Decaf448Error`).

```python
import os
from decaf448 import Tweak
from x448decaf import KeyPair, derive_key, exchange

alice = KeyPair.from_bytes_wide(os.urandom(112))
bob = KeyPair.from_bytes_wide(os.urandom(112))

shared_ab = alice.exchange(bob.public_key(), b"session-v1")
shared_ba = exchange(bob.secret_key(), alice.public_key(), b"session-v1")
assert shared_ab == shared_ba

key_64 = derive_key(alice.secret_key(), bob.public_key(), 64, b"session-v1")
assert key_64[:32] != bytes(shared_ab)

tweak = Tweak.from_bytes_wide(os.urandom(112))
alice_tw = alice.tweak_add(tweak)
alice_pk_tw = alice.public_key().tweak_add(tweak)
assert alice_tw.exchange(bob.public_key(), b"tweaked") == bob.exchange(alice_pk_tw, b"tweaked")

shared_ab.zeroize()
shared_ba.zeroize()
alice_tw.zeroize()
alice.zeroize()
bob.zeroize()
```

Build and test locally with `uv`, `maturin`, and `pytest` (installing `decaf448` first from the submodule):

```sh
uv venv python/.venv --python 3.12
uv pip install --python python/.venv/bin/python pytest

# Build wheels cleanly (keeps deps/decaf448 working tree untouched)
uv tool run maturin build -m deps/decaf448/python/Cargo.toml -i python/.venv/bin/python -o python/dist
uv tool run maturin build -m python/Cargo.toml -i python/.venv/bin/python -o python/dist
uv pip install --python python/.venv/bin/python --find-links python/dist --reinstall python/dist/x448decaf-*.whl

# Or, once decaf448 is installed in python/.venv, iterate with editable installs:
# VIRTUAL_ENV="$PWD/python/.venv" uv tool run maturin develop --uv -m python/Cargo.toml

python/.venv/bin/pytest python/tests/test_x448decaf.py -v
```

Verify PyO3 Rust compilation alone without Maturin:

```sh
cargo check --manifest-path python/Cargo.toml
```

### Go Module (`go/` — `github.com/cyphernet-labs/x448decaf/go`)

Idiomatic Go 1.24+ bindings ([`go/README.md`](go/README.md)) re-exporting `decaf448.SecretKey`, `decaf448.PublicKey`, and `decaf448.Tweak` as identical Go type aliases and storing `SharedKey` off-heap in `decaf448.SecretBuffer`:

```go
alice, _ := x448decaf.KeyPairFromWideBytes(bytes.Repeat([]byte{0x07}, x448decaf.WideScalarLen))
defer alice.Close()
bob, _ := x448decaf.KeyPairFromWideBytes(bytes.Repeat([]byte{0x0b}, x448decaf.WideScalarLen))
defer bob.Close()

sharedAB, _ := alice.Exchange(bob.PublicKey(), []byte("session-v1"))
defer sharedAB.Close()
sharedBA, _ := bob.Exchange(alice.PublicKey(), []byte("session-v1"))
defer sharedBA.Close()
```

```sh
./go/scripts/test.sh
./go/scripts/package.sh --host-only
```

### Flutter & Dart Package (`flutter/` — `package:x448decaf/x448decaf.dart`)

Dart 3.10+ & Flutter `hooks` + `code_assets` (`@Native` leaf FFI) bindings ([`flutter/README.md`](flutter/README.md)) sharing `package:decaf448/decaf448.dart` key types and off-heap `SecretPointer` zeroization:

```dart
final alice = KeyPair.fromWideBytes(Uint8List(112)..fillRange(0, 112, 0x07));
final bob = KeyPair.fromWideBytes(Uint8List(112)..fillRange(0, 112, 0x0b));
final sharedAB = alice.exchange(bob.publicKey(), context: Uint8List.fromList(utf8.encode('session-v1')));
final sharedBA = bob.exchange(alice.publicKey(), context: Uint8List.fromList(utf8.encode('session-v1')));
assert(sharedAB == sharedBA);
```

```sh
./flutter/scripts/test.sh
./flutter/scripts/package.sh --host-only
```

### Swift 6 Package (`swift/` — `import X448Decaf`)

Swift 6 bindings ([`swift/README.md`](swift/README.md)) with typed `throws(X448DecafError)`, `Sendable` conformance, `SecretBox` heap zeroization, and 9-target `.artifactbundle` staging:

```swift
import X448Decaf

let alice = try KeyPair.fromWideBytes([UInt8](repeating: 0x07, count: wideScalarLength))
let bob = try KeyPair.fromWideBytes([UInt8](repeating: 0x0b, count: wideScalarLength))
let sharedAB = try alice.exchange(peerPublicKey: bob.publicKey, context: Array("session-v1".utf8))
let sharedBA = try bob.exchange(peerPublicKey: alice.publicKey, context: Array("session-v1".utf8))
assert(sharedAB == sharedBA)
```

```sh
(cd swift && swift test)
./swift/scripts/package.sh --host-only
```

### Kotlin / JVM 22+ Library (`kotlin/` — `io.cyphernet:x448decaf`)

Zero-JNI Project Panama (`java.lang.foreign.*`) bindings ([`kotlin/README.md`](kotlin/README.md)) sharing `io.cyphernet.decaf448` key types and off-heap `SecretSegment` arenas:

```kotlin
KeyPair.fromWideBytes(ByteArray(112) { 0x07 }).use { alice ->
    KeyPair.fromWideBytes(ByteArray(112) { 0x0b }).use { bob ->
        val ctx = "session-v1".encodeToByteArray()
        alice.exchange(bob.publicKey(), ctx).use { sharedAB ->
            bob.exchange(alice.publicKey(), ctx).use { sharedBA ->
                check(sharedAB == sharedBA)
            }
        }
    }
}
```

```sh
./kotlin/scripts/test.sh
./kotlin/scripts/package-maven.sh --host-only
```

### JavaScript & TypeScript Package (`js/` — `x448decaf`)

Zero-import `wasm32-freestanding` ES module + TypeScript declarations ([`js/README.md`](js/README.md)) sharing `decaf448` key classes and `decaf448/wasm`'s linear-memory `ScratchArena`:

```js
import { KeyPair } from 'x448decaf';

using alice = KeyPair.fromWideBytes(new Uint8Array(112).fill(0x07));
using bob = KeyPair.fromWideBytes(new Uint8Array(112).fill(0x0b));
const ctx = new TextEncoder().encode('session-v1');
using sharedAB = alice.exchange(bob.publicKey(), ctx);
using sharedBA = bob.exchange(alice.publicKey(), ctx);
console.assert(sharedAB.equals(sharedBA));
```

```sh
(cd js && npm test && npm pack --dry-run)
```

### Gig Package (`gig/` — Memory-Safe Gig 0.2 + Stackful Coroutines)

The [`gig/`](gig/README.md) directory provides a complete standalone **[Gig 0.2](https://gig-lang.org)** ([`UBIDECO/gig`](https://github.com/UBIDECO/gig)) implementation of `x448decaf-v1` built on `decaf448/gig`, featuring zero `&mut`, affine `.wipe_on_drop` `SharedKey` / `SecretKey` / `KeyPair` handles, `freeze` deep immutability, lexical `region` arenas, and structured concurrency (`scope`, `spawn`, aggregate `join`) over cooperative stackful coroutines (`std.Io.FiberBackend`) or OS threads (`std.Io.Threaded`):

```gig
const alice = try x448decaf.KeyPair.fromSeedWide(seed_a);
const shared = try x448decaf.exchangeIo(alice.secretKey(), bob_pk, "session-v1", io);
```

See [`gig/README.md`](gig/README.md) and [`gig/examples/concurrent_ecdh.gig`](gig/examples/concurrent_ecdh.gig) for build and test commands.

See [`docs/publishing.md`](docs/publishing.md) for the complete multi-language pre-release verification matrix and zero-Zig publishing instructions.

---

## Benchmarks (`v0.1.0` vs `v0.2.0`)

Measured on `aarch64-macos` (`zig build bench -Doptimize=ReleaseFast`, 7 trials per operation; see [`bench/README.md`](bench/README.md) for full Zig, Rust, and Python tables):

| Operation | `v0.1.0` Median | `v0.2.0` Median | Speedup | `v0.2.0` Throughput |
| --- | ---: | ---: | ---: | ---: |
| `KeyPair.fromSecretKey (56B)` | 524.23 us | **35.21 us** | **14.89x** | 28,404 ops/s |
| `KeyPair.fromSeedWide (112B)` | 527.77 us | **35.29 us** | **14.96x** | 28,340 ops/s |
| `KeyPair.tweakAdd (56B)` | 552.69 us | **35.43 us** | **15.60x** | 28,226 ops/s |
| `exchange (32B, empty ctx)` | 1,094.83 us | **133.89 us** | **8.18x** | 7,469 ops/s |
| `KeyPair.exchange (32B, 32B ctx)` | 1,090.80 us | **133.69 us** | **8.16x** | 7,480 ops/s |
| `deriveKey (64B, 32B ctx)` | 1,093.24 us | **133.70 us** | **8.18x** | 7,479 ops/s |
| `deriveKey (256B, 128B ctx)` | 1,100.35 us | **134.31 us** | **8.19x** | 7,445 ops/s |

---

## Security Properties, Memory Hygiene & Known Limitations

### Constant-Time Execution

- Every secret-dependent operation in both the pure-Zig `x448decaf` module and the `libx448decaf` C ABI is empirically trace-checked across **18 bare-metal QEMU target / CPU / optimization configurations** (`thumb-cortex_m4`, `aarch64`, `x86_64`, `riscv64` × `Debug`, `ReleaseSafe`, `ReleaseSmall`, `ReleaseFast`, `272` traced calls each) via [`zig build ct-check`](tools/ct-trace/README.md), requiring a single invariant instruction-address trace and memory-address trace across 16 edge and pseudorandom secrets.
- Secret scalar multiplication (`S = x * Q`, `pk_self = x * G`) executes in constant time with respect to secret scalars via `decaf448` `v0.2.0`'s division-free, branch-free signed 4-bit fixed-window arithmetic with unconditional linear table scans across all 8 entries (`ctMask` / `ctBarrierU32` volatile barriers, zero secret-dependent branches or secret-indexed memory lookups).
- Public-key transcript ordering (`decaf448.orderPublicKeys`), cached `KeyPair.public_key` verification (`decaf448.ctEql56Bit`), and canonical identity detection (`decaf448.ctIsZero56Bit`) operate branchlessly across all 14 `u32` words (`56` bytes) through `decaf448.ctBarrierU32` volatile barriers.
- Rust, Python, Go, Flutter/Dart, Swift, Kotlin, and JavaScript `SharedKey` equality comparisons run in constant time via `decaf448`'s constant-time equality primitives.
- Zig and C test suites include `std.crypto.timing_safe.classify` / `declassify` taint tests compatible with Valgrind (`-fvalgrind`) on Valgrind-supported hosts.
- Validation of untrusted inputs (non-canonical secret keys, invalid/identity peer public keys, zero output lengths) returns early on invalid inputs; validity is part of the API contract.

### Memory Hygiene Scope & Limits

- **Explicitly wiped**:
  - Inside `libx448decaf` (`src/x448.zig`): all `x448decaf`-owned secret stack temporaries — parsed `Scalar`, curve `Element` buffers (`Element.zeroize`), raw `S.encode()` bytes, the 196-byte transcript header, and the **entire** `Shake256` struct (`secureZeroShake` via `decaf448.wipeAligned`, including the 64-byte capacity and 136-byte absorb/squeeze buffer that Zig's `Shake256.final()` leaves uncleared) — are wiped via volatile word stores on both success and error exit paths.
  - Inside Rust (`rust/x448decaf`): `SecretKey::as_ffi()` and `PublicKey::as_ffi()` pass FFI pointers directly in place without creating extra stack secret copies; `SharedKey`, `KeyPair` (via `decaf448::SecretKey`), and `exchange`'s internal `SharedKey` buffer on error are wiped via `x448decaf_zeroize` / `decaf448_zeroize`. Caller-provided `derive_key` output buffers are left unmodified on error and should be wiped by the caller via `x448decaf::zeroize`.
  - Inside Python (`python/`): `SharedKey` and `KeyPair` wipe their native Rust storage in place on `.zeroize()`, context-manager exit (`with`), and garbage collection (`Drop`), and Rust temporary copies extracted from Python `bytearray` inputs are wiped via `x448decaf::zeroize` on `Drop`.
  - Inside Go (`go/`), Flutter/Dart (`flutter/`), Swift (`swift/`), Kotlin/JVM (`kotlin/`), and JavaScript/WebAssembly (`js/`): `SharedKey` and `KeyPair` store secret bytes in zeroizing native/linear-memory containers (`SecretBuffer`, `SecretPointer`, `SecretBox`, `SecretSegment`, and `ScratchArena`) wiped deterministically via `x448decaf_zeroize` / `decaf448_zeroize` on `.Close()` / `.dispose()` / `.close()` / `[Symbol.dispose]()` or runtime finalization.
- **Inherent limits (NOT guaranteed wiped)**:
  - Compiler ABI parameter/return copies, register spills, and stack residue inside popped callee frames of upstream `decaf448` (`Element.decode`, `Element.encode`, `sqrtRatioM1`, `scalarMul`) and Zig's `std.crypto` SHAKE256/Keccak permutation cannot be scrubbed by `x448decaf`.
  - In Python, immutable `bytes` objects (including caller-supplied `bytes`, `.to_bytes()` return values, and transient `bytes` created when bridging `decaf448.SecretKey` or `memoryview.tobytes()`) cannot be wiped in place under CPython's immutability model and `#![forbid(unsafe_code)]`.
  - Callers are responsible for wiping their own secret key buffers and derived key output buffers when no longer needed.

### Embedded Stack Usage & Freestanding Requirements (ARM Cortex-M4)

- **Zero `libc`, zero heap, zero `u128`**: `libx448decaf.a` compiles for `thumb-freestanding-none` (`-mcpu cortex_m4`) with zero `libc`, zero OS syscalls, zero dynamic allocation, and zero `u128` software-emulation helpers (requiring only standard compiler-rt/libgcc `memcpy`/`memset`, plus 64-bit shift helpers such as `__ashldi3`/`__lshrdi3` in `ReleaseSmall`).
- **Measured ARM Cortex-M4 peak stack depth**: Full-call-chain worst-case stack usage for `x448decaf_exchange` and `x448decaf_derive_key` is **`10,968 B` (~10.71 KiB) in `ReleaseFast`** and **`16,208 B` (~15.83 KiB) in `ReleaseSmall`** (`16 B` for `x448decaf_zeroize`), empirically verified via Cortex-M4 QEMU stack watermarking.
- **Call-chain breakdown**: Peak stack depth is governed by upstream `decaf448` `v0.2.0`'s signed 4-bit fixed-window `Element.scalarMul` (8-entry `CachedPoint` stack table), which consumes **`10,108 B`** (`ReleaseFast`). `x448decaf` isolates `parseSecretKey`, `Element.decode`, `derivePublicKeyBytes`, `deriveWithValidatedInputs`, `Element.scalarMul`, `Element.encode`, and `deriveTranscriptKey` into separate sibling frames, adding **`860 B`** above `decaf448`'s `scalarMul` baseline. Cortex-M4 firmware integrators should budget at least **12 KiB** (`ReleaseFast`) or **17 KiB** (`ReleaseSmall`) of stack (including caller and interrupt frame headroom).

### Out-of-Scope Threats

- Physical side-channel attacks (SPA/DPA power analysis, electromagnetic emanations) — no scalar blinding or projective coordinate randomization.
- Fault-injection / glitching attacks (voltage, clock, laser).
- Entropy generation and higher-level protocol replay/authentication properties beyond transcript key binding.

---

## License & References

Licensed under the [Apache License, Version 2.0](LICENSE) (contributions subject to [DCO](DCO)).

- [RFC 9496: The ristretto255 and decaf448 Groups](https://www.rfc-editor.org/rfc/rfc9496)
- [FIPS 202: SHA-3 Standard — Permutation-Based Hash and Extendable-Output Functions (SHAKE256)](https://csrc.nist.gov/pubs/fips/202/final)
- [`cyphernet-labs/decaf448.zig`](https://github.com/cyphernet-labs/decaf448.zig)
