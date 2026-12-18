# `x448decaf` — Swift 6 Bindings

Safe, idiomatic **Swift 6** package for **X448-Decaf (`x448decaf-v1`)**—a minimal, prime-order, cofactor-free Elliptic Curve Diffie-Hellman (ECDH) key exchange and SHAKE256 key derivation library built directly on RFC 9496 **Decaf448** (`Decaf448`), backed by the freestanding, constant-time Zig implementation in `libx448decaf`.

Re-exports `Decaf448` (`SecretKey`, `PublicKey`, `Tweak`, `Scalar`, `Element`, `Decaf448Error`, `SecretBox`, and constant-time/zeroizing utilities) so `libdecaf448.a` and `libx448decaf.a` link side-by-side with shared key types and zero symbol collisions.

## Highlights

- **Symmetric Prime-Order ECDH (`x448decaf-v1`)**: `exchange(secretKey:peerPublicKey:context:)` derives a 32-byte `SharedKey` and `deriveKey(...)` squeezes arbitrary-length (`>= 1` byte) SHAKE256 key material over the canonical sorted-public-key transcript. Raw 56-byte shared curve points are never exposed, and distinct output lengths produce cryptographically independent streams.
- **Shared `Decaf448` Key Types & Homomorphic Tweaking**: Reuses `Decaf448.SecretKey`, `Decaf448.PublicKey`, and `Decaf448.Tweak` directly; `KeyPair` (`Keypair` alias) wraps `Decaf448.KeyPair` with `tweakAdd(_:)`, `exchange(...)`, and `deriveKey(...)`, plus convenience extensions and `exchangeKeyPair` / `deriveKeyPair` helpers on `Decaf448.KeyPair`.
- **Zero-Copy FFI & Memory Hygiene**:
  - Passes `SecretKey` and `PublicKey` buffers directly by pointer into `libx448decaf` via `withUnsafeBytes` without staging extra secret copies on the Swift stack.
  - `SharedKey` is backed by `SecretBox<x448decaf_shared_key_t>` (heap-allocated and wiped automatically on `deinit` or in place via `shared.zeroize()`), compares in constant time (`==`), and redacts secrets in `String(reflecting:)` (`"SharedKey([REDACTED])"`).
  - Caller-supplied `deriveKey(..., into:)` buffers remain completely untouched on error.
- **Typed Throws & Strict Concurrency**: Every fallible API uses Swift 6 typed `throws(X448DecafError)` and all public types conform to `Sendable`.
- **Zero-Zig Consumer Distribution**: `./swift/scripts/package.sh` cross-compiles all 9 Apple & Linux targets into a precompiled `staticLibrary` `.artifactbundle` and verifies `ZIG=/nonexistent` builds against a staged `decaf448` package.

## Quick Start

```swift
import X448Decaf

let alice = try KeyPair.fromWideBytes([UInt8](repeating: 0x07, count: wideScalarLength))
let bob = try KeyPair.fromWideBytes([UInt8](repeating: 0x0B, count: wideScalarLength))

// Symmetric 32-byte SharedKey (auto-wiped on deinit, redacted debugDescription, constant-time ==)
let sharedAB = try alice.exchange(peerPublicKey: bob.publicKey, context: Array("session-v1".utf8))
let sharedBA = try exchange(
    secretKey: bob.secretKey,
    peerPublicKey: alice.publicKey,
    context: Array("session-v1".utf8)
)
assert(sharedAB == sharedBA)

// Arbitrary-length domain-separated SHAKE256 derivation
var key64 = try alice.deriveKey(peerPublicKey: bob.publicKey, length: 64, context: Array("session-v1".utf8))
defer { zeroize(&key64) }

// Homomorphic additive key tweaking interoperability
let tweak = try Tweak.fromWideBytes([UInt8](repeating: 0x42, count: wideScalarLength))
let aliceTweaked = try alice.tweakAdd(tweak)
let alicePkTweaked = try alice.publicKey.tweakAdd(tweak)
assert(
    try aliceTweaked.exchange(peerPublicKey: bob.publicKey, context: Array("tweaked".utf8))
        == bob.exchange(peerPublicKey: alicePkTweaked, context: Array("tweaked".utf8))
)
```

## Running Tests

```sh
cd swift
swift test
```

## Staging & Publishing

```sh
# Cross-compile all 9 Apple/Linux targets and verify the staged zero-Zig package:
./swift/scripts/package.sh --version 0.2.0
```

## License

Apache-2.0
