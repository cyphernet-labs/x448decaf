# `x448decaf` — Kotlin / JVM 22+ Project Panama Bindings

Idiomatic **Kotlin / JVM 22+** package (`io.cyphernet:x448decaf`) for **X448-Decaf (`x448decaf-v1`)**—prime-order, cofactor-free Elliptic Curve Diffie-Hellman (ECDH) key exchange and domain-separated **SHAKE256** key derivation over RFC 9496 **Decaf448**, bound directly to the freestanding Zig `libx448decaf` core via the **Java 22+ Foreign Function & Memory (Project Panama) API** (`java.lang.foreign.*`).

Builds directly on `io.cyphernet:decaf448`, sharing `SecretKey`, `PublicKey`, `Tweak`, `Scalar`, `Element`, and `io.cyphernet.decaf448.KeyPair` with zero duplicate key wrappers and full homomorphic additive key-tweaking interoperability.

## Highlights

- **Zero JNI Boilerplate**: Uses pure JDK 22+ `Linker.nativeLinker()`, `MemorySegment`, and `StructLayout` verified at class-load time against `include/x448decaf.h`.
- **Off-Heap Secret Storage (`SharedKey` & `KeyPair`)**: Derived 32-byte `SharedKey` values and `KeyPair` secrets live off-heap in isolated `SecretSegment` arenas, wipe deterministically on `.close()` / `.use { ... }` (with GC `Cleaner` fallback), compare in constant time, and redact secrets in `toString()`.
- **Zero-Copy Inputs & Atomic Output Buffers**: `SecretKey.withSegment` passes off-heap secret pointers directly into `libx448decaf`, `deriveKeyInto` leaves caller `ByteArray` buffers untouched on any error, and `zeroize(ByteArray)` wipes JVM heap buffers in place via `Linker.Option.critical(true)`.
- **All-in-One Cross-Platform Maven JAR**: `./kotlin/scripts/package-maven.sh` cross-compiles all 6 64-bit desktop/server targets (`macos-aarch64`, `macos-x86_64`, `linux-x86_64`, `linux-aarch64`, `windows-x86_64`, `windows-aarch64`) into a single Maven Central Portal `.zip` bundle.

## Quick Start

```kotlin
import io.cyphernet.x448decaf.KeyPair
import io.cyphernet.x448decaf.Tweak
import io.cyphernet.x448decaf.deriveKey
import io.cyphernet.x448decaf.exchange
import io.cyphernet.x448decaf.zeroize

val ctx = "session-v1".encodeToByteArray()

KeyPair.fromWideBytes(ByteArray(112) { 0x07 }).use { alice ->
    KeyPair.fromWideBytes(ByteArray(112) { 0x0B }).use { bob ->
        alice.exchange(bob.publicKey(), ctx).use { sharedAb ->
            exchange(bob.secretKey(), alice.publicKey(), ctx).use { sharedBa ->
                check(sharedAb == sharedBa)
            }
        }

        val keyMaterial = deriveKey(alice.secretKey(), bob.publicKey(), length = 64, context = ctx)
        zeroize(keyMaterial)

        Tweak.fromWideBytes(ByteArray(112) { 0x42 }).use { tweak ->
            alice.tweakAdd(tweak).use { aliceTweaked ->
                val alicePkTweaked = alice.publicKey().tweakAdd(tweak)
                aliceTweaked.exchange(bob.publicKey(), ctx).use { s1 ->
                    bob.exchange(alicePkTweaked, ctx).use { s2 ->
                        check(s1 == s2)
                    }
                }
            }
        }
    }
}
```

> Run your JVM with `--enable-native-access=ALL-UNNAMED` so Project Panama downcalls execute without restricted-method warnings.

## Running Tests & Packaging

```sh
# Standalone JDK 22+ + kotlinc test runner:
./kotlin/scripts/test.sh

# Or via Gradle (JDK 22+):
cd kotlin && gradle test

# Build a complete 6-platform Maven Central Portal bundle:
./kotlin/scripts/package-maven.sh
```

## License

Apache-2.0
