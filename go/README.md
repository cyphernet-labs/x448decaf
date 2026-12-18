# `x448decaf` — Go Bindings

Idiomatic **Go 1.24+** module (`github.com/cyphernet-labs/x448decaf/go`, `package x448decaf`) for **X448-Decaf (`x448decaf-v1`)** — prime-order, cofactor-free Elliptic Curve Diffie-Hellman (ECDH) key exchange over RFC 9496 **Decaf448** (`github.com/cyphernet-labs/decaf448.zig/go`) and **SHAKE256**, backed by the freestanding, constant-time Zig implementation in `libx448decaf`.

## Highlights

- **Shared `decaf448` Key Types & Zero Symbol Collisions**: Re-exports `decaf448.SecretKey`, `decaf448.PublicKey`, `decaf448.Tweak`, `decaf448.Scalar`, and `decaf448.Element` as identical Go type aliases, linking `libx448decaf` and `libdecaf448` side-by-side with zero duplicate symbols.
- **Role-Free Symmetric ECDH & SHAKE256 XOF KDF**: `Exchange`, `DeriveKey`, `DeriveKeyInto`, `KeyPair` (`Keypair` alias), `ExchangeKeyPair`, and `DeriveKeyPair` never expose raw 56-byte shared curve points and bind `u64_le(outLen)` and `context` injectively into the SHAKE256 transcript.
- **Off-Heap Secret Memory Hygiene**: `SharedKey` and `KeyPair` store secret bytes off-heap in `decaf448.SecretBuffer` outside the Go GC heap, wiped via `decaf448_zeroize` on deterministic `.Close()` / `.Zeroize()` (`io.Closer`) or Go 1.24+ `runtime.AddCleanup`, and redact secrets in `String()` / `GoString()`.
- **Zero-Zig Static Single-Binary Distribution**: `./go/scripts/package.sh` cross-compiles zero-`libc` static `libx448decaf.a` archives across all **6 64-bit Go platforms** (`darwin_arm64`, `darwin_amd64`, `linux_amd64`, `linux_arm64`, `windows_amd64`, `windows_arm64`).

## Quick Start

```go
package main

import (
	"bytes"

	x448decaf "github.com/cyphernet-labs/x448decaf/go"
)

func main() {
	alice, err := x448decaf.KeyPairFromWideBytes(bytes.Repeat([]byte{0x07}, x448decaf.WideScalarLen))
	if err != nil {
		panic(err)
	}
	defer alice.Close()

	bob, err := x448decaf.KeyPairFromWideBytes(bytes.Repeat([]byte{0x0b}, x448decaf.WideScalarLen))
	if err != nil {
		panic(err)
	}
	defer bob.Close()

	ctx := []byte("session-v1")
	sharedAB, err := alice.Exchange(bob.PublicKey(), ctx)
	if err != nil {
		panic(err)
	}
	defer sharedAB.Close()

	sharedBA, err := bob.Exchange(alice.PublicKey(), ctx)
	if err != nil || !sharedAB.Equal(sharedBA) {
		panic("ECDH symmetry check failed")
	}

	// Homomorphic additive key tweaking interoperability:
	tweak, err := x448decaf.TweakFromWideBytes(bytes.Repeat([]byte{0x2a}, x448decaf.WideScalarLen))
	if err != nil {
		panic(err)
	}
	defer tweak.Close()

	aliceTw, err := alice.TweakAdd(tweak)
	if err != nil {
		panic(err)
	}
	defer aliceTw.Close()

	alicePkTw, err := alice.PublicKey().TweakAdd(tweak)
	if err != nil {
		panic(err)
	}

	twAB, _ := aliceTw.Exchange(bob.PublicKey(), []byte("tweaked"))
	defer twAB.Close()
	twBA, _ := bob.Exchange(alicePkTw, []byte("tweaked"))
	defer twBA.Close()
	if !twAB.Equal(twBA) {
		panic("tweaked ECDH check failed")
	}
}
```

## Running Tests & Packaging

```sh
# Run go vet + full unit, reference vector, interop, and C ABI test suites:
./go/scripts/test.sh

# Stage a zero-Zig 6-platform statically linked Go module:
./go/scripts/package.sh --version 0.2.0
```

## License

Apache-2.0
