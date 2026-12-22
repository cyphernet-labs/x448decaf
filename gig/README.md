# X448-Decaf in Gig 0.2 (`x448decaf` & `libx448decaf`)

*__NB: The library has not undergone a full independent audit yet; use it at your own risk.
It is strictly advised against using the library in any production system.__*

A memory-safe, constant-time **[Gig 0.2](https://gig-lang.org)** ([`UBIDECO/gig`](https://github.com/UBIDECO/gig)) implementation of **`x448decaf-v1`** prime-order Elliptic Curve Diffie-Hellman (ECDH) built directly on [`decaf448/gig`](../../decaf448/gig/README.md) ([RFC 9496](https://www.rfc-editor.org/rfc/rfc9496)) and **SHAKE256**, providing:

1. **Pure-Gig 0.2 module (`gig/src/root.gig`)** — reuses `decaf448`'s `.wipe_on_drop` affine `SecretKey`, `Tweak`, and `KeyPair`, returns derived session keys as affine `.wipe_on_drop` `unique SharedKey` handles, and executes single-peer (`exchangeIo`) and multi-peer (`exchangeBatchFixed`, `exchangeBatchRegion`) exchanges over **structured concurrency + stackful coroutines** (`scope`, `spawn`, aggregate `join`, `std.Io`) with zero `async` coloring.
2. **Freestanding C static library (`gig/src/c_api.gig` + `gig/include/x448decaf.h`)** — drop-in ABI-identical 3-symbol C99/C11/C++ archive (`libx448decaf.a`) with zero `decaf448_*` symbol collisions.

---

## Module Layout

```text
gig/
├── README.md                        # Package documentation, safety & concurrency guide
├── include/
│   └── x448decaf.h                  # Freestanding C99/C11/C++ header (3 symbols)
├── examples/
│   └── concurrent_ecdh.gig          # End-to-end affine SharedKey + scope/spawn/join example
└── src/
    ├── x448.gig                     # Core x448decaf-v1 ECDH + SHAKE256 KDF, SharedKey, *Io
    ├── concurrent.gig               # Structured concurrency (scope/spawn/join) batch ECDH
    ├── root.gig                     # Pure-Gig 0.2 module entry point (zero C exports)
    └── c_api.gig                    # 3 callconv(.c) exports behind explicit `unsafe`
```

---

## Building & Testing with `gig`

Requires the **[Gig 0.2 compiler](https://github.com/UBIDECO/gig)** (`gig`) and the sibling [`../decaf448`](../../decaf448/gig/README.md) repository.

```sh
# 1. Check canonical Gig formatting across all sources and examples
gig fmt --check gig/src gig/examples

# 2. Run the full Gig unit, RFC 9496 + SHAKE256 vector, memory-safety, and concurrency test suite
gig test -Werror -target x86_64-linux \
    --dep decaf448 \
    -Mroot=gig/src/root.gig \
    -Mdecaf448=../decaf448/gig/src/root.gig

gig test -Werror -target x86_64-linux \
    --dep decaf448 \
    -Mroot=gig/src/c_api.gig \
    -Mdecaf448=../decaf448/gig/src/root.gig

# 3. Run the concurrent ECDH example importing both `x448decaf` and `decaf448`
gig run -Werror -target x86_64-linux \
    --dep x448decaf \
    -Mroot=gig/examples/concurrent_ecdh.gig \
    --dep decaf448 \
    -Mx448decaf=gig/src/root.gig \
    -Mdecaf448=../decaf448/gig/src/root.gig

# 4. Build the freestanding C static archive (`libx448decaf.a`)
gig build-lib -target x86_64-linux -OReleaseFast \
    --dep decaf448 \
    -Mroot=gig/src/c_api.gig \
    -Mdecaf448=../decaf448/gig/src/root.gig \
    -femit-bin=gig/gig-out/libx448decaf.a
```
