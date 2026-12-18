# `x448decaf` — JavaScript & TypeScript WebAssembly Bindings

ES module (`type: "module"`) and TypeScript (`.d.ts`) package for **X448-Decaf (`x448decaf-v1`)** — prime-order Elliptic Curve Diffie-Hellman (ECDH) key exchange over RFC 9496 **Decaf448** and **SHAKE256**, compiled directly from the freestanding Zig `libx448decaf` core to a zero-import **`wasm32-freestanding`** WebAssembly module (`wasm/x448decaf.wasm`).

Built directly on [`decaf448`](https://www.npmjs.com/package/decaf448) and `decaf448/wasm`, reusing `SecretKey`, `PublicKey`, `Tweak`, `Decaf448Error`, `ScratchArena`, and `createWasmRuntime` without duplicating key classes or FFI infrastructure across **Node.js 20+**, **Deno**, **Bun**, **Browsers**, and **Edge Workers**.

## Highlights

- **Universal Freestanding WebAssembly**: Zero host imports (`WebAssembly.Module.imports(mod).length === 0`) and strictly 3 C ABI exports (`x448decaf_exchange`, `x448decaf_derive_key`, `x448decaf_zeroize`).
- **Role-Free Symmetric Transcript (`x448decaf-v1`)**: Lexicographically orders `(pk_self, peer_pk)` and derives domain-separated, length-framed SHAKE256 output without ever exposing raw 56-byte curve points.
- **Direct `decaf448` Interoperability & Homomorphic Tweaking**: Accepts `SecretKey`, `PublicKey`, `Tweak`, and `decaf448.KeyPair` objects directly alongside canonical 56-byte `Uint8Array` views, while rejecting swapped key classes with `TypeError`.
- **Deterministic Memory Hygiene**:
  - Every Wasm call stages inputs/outputs in `ScratchArena` isolated above `__stack_pointer` and wipes them via `x448decaf_zeroize` in a `finally` block.
  - `SharedKey` and `KeyPair` support explicit `.zeroize()`, `[Symbol.dispose]()` (`using`), `FinalizationRegistry` cleanup, constant-time `equals()`, and redacted `toString()` / `util.inspect`.

## Quick Start

```js
import { KeyPair, Tweak, deriveKey, exchange } from 'x448decaf';

const enc = new TextEncoder();
using alice = KeyPair.fromWideBytes(new Uint8Array(112).fill(0x07));
using bob = KeyPair.fromWideBytes(new Uint8Array(112).fill(0x0b));

using sharedAB = alice.exchange(bob.publicKey(), enc.encode('session-v1'));
using sharedBA = exchange(bob.secretKey(), alice.publicKey(), enc.encode('session-v1'));
console.assert(sharedAB.equals(sharedBA));

const key64 = deriveKey(alice.secretKey(), bob.publicKey(), 64, enc.encode('session-v1'));

// Homomorphic additive key tweaking interoperability
using tweak = Tweak.fromWideBytes(new Uint8Array(112).fill(0x42));
using aliceTweaked = alice.tweakAdd(tweak);
const alicePkTweaked = alice.publicKey().tweakAdd(tweak);
console.assert(
  aliceTweaked
    .exchange(bob.publicKey(), enc.encode('tweaked'))
    .equals(bob.exchange(alicePkTweaked, enc.encode('tweaked'))),
);
```

### Browser / Edge Worker Initialization

Node.js, Deno, and Bun initialize `decaf448.wasm` and `x448decaf.wasm` automatically on import. In Browser or Edge runtimes without `node:fs`, pass the `.wasm` bytes or `WebAssembly.Module` once to `initSync`:

```js
import { KeyPair, initSync } from 'x448decaf';
import decafWasmUrl from 'decaf448/decaf448.wasm?url';
import x448WasmUrl from 'x448decaf/x448decaf.wasm?url';

const [x448Bytes, decafBytes] = await Promise.all([
  fetch(x448WasmUrl).then((r) => r.arrayBuffer()),
  fetch(decafWasmUrl).then((r) => r.arrayBuffer()),
]);
initSync(x448Bytes, decafBytes);
```

## Running Tests & Packaging

```sh
cd js
npm test
npm pack --dry-run
```

## License

Apache-2.0
