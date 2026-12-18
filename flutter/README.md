# `x448decaf` — Flutter & Dart Bindings

Idiomatic **Flutter & Dart 3.10+** package (`package:x448decaf/x448decaf.dart`) for **X448-Decaf (`x448decaf-v1`)** — prime-order, cofactor-free Elliptic Curve Diffie-Hellman (ECDH) key exchange over RFC 9496 **Decaf448** (`package:decaf448/decaf448.dart`) and **SHAKE256**, backed by the freestanding, constant-time Zig implementation in `libx448decaf`.

Uses the modern Dart & Flutter **`hooks` + `code_assets` (`@Native`)** build system—no legacy platform-channel boilerplate, `Podfile`, `CMakeLists.txt`, or Gradle JNI glue required.

## Highlights

- **Shared `decaf448` Key Types & Zero Symbol Collisions**: Re-exports `SecretKey`, `PublicKey`, `Tweak`, `Scalar`, and `Element` directly from `package:decaf448/decaf448.dart`, loading `libx448decaf` alongside `libdecaf448` with zero duplicate symbols.
- **Role-Free Symmetric ECDH & SHAKE256 XOF KDF**: `exchange`, `deriveKey`, `deriveKeyInto`, `KeyPair` (`Keypair` alias), `exchangeKeyPair`, and `deriveKeyPair` never expose raw 56-byte shared curve points and bind `u64_le(outLen)` and `context` injectively into the SHAKE256 transcript.
- **Off-Heap Secret Memory Hygiene**: `SharedKey` and `KeyPair` store secret bytes off-heap in `SecretPointer`, wiped via `decaf448_zeroize` on deterministic `.dispose()` / `.close()` / `.zeroize()` or Dart GC `Finalizer` cleanup, and redact secrets in `toString()`.
- **Zero-Zig `pub.dev` Distribution Across 12 Targets**: `./flutter/scripts/package.sh` cross-compiles all **12 Android, iOS, macOS, Linux, and Windows** targets via Zig so end users need zero Zig installation.

## Quick Start

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:x448decaf/x448decaf.dart';

void main() {
  final alice = KeyPair.fromWideBytes(Uint8List(112)..fillRange(0, 112, 0x07));
  final bob = KeyPair.fromWideBytes(Uint8List(112)..fillRange(0, 112, 0x0b));
  final ctx = Uint8List.fromList(utf8.encode('session-v1'));

  final sharedAB = alice.exchange(bob.publicKey(), context: ctx);
  final sharedBA = bob.exchange(alice.publicKey(), context: ctx);
  assert(sharedAB == sharedBA);

  // Homomorphic additive key tweaking interoperability:
  final tweak = Tweak.fromWideBytes(Uint8List(112)..fillRange(0, 112, 0x2a));
  final aliceTw = alice.tweakAdd(tweak);
  final alicePkTw = alice.publicKey().tweakAdd(tweak);

  final twAB = aliceTw.exchange(bob.publicKey());
  final twBA = bob.exchange(alicePkTw);
  assert(twAB == twBA);

  sharedAB.dispose();
  sharedBA.dispose();
  twAB.dispose();
  twBA.dispose();
  aliceTw.dispose();
  tweak.dispose();
  alice.dispose();
  bob.dispose();
}
```

## Running Tests & Packaging

```sh
# Run dart analyze --fatal-infos + full FFI & reference-vector test suites:
./flutter/scripts/test.sh

# Cross-compile all 12 mobile/desktop targets and verify zero-Zig execution:
./flutter/scripts/package.sh --version 0.2.0
```

## License

Apache-2.0
