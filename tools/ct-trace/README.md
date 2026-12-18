# Constant-Time Trace Check (`zig build ct-check`)

Verifies empirically that every secret-dependent operation in both the pure-Zig `x448decaf` module (`src/root.zig`, `src/x448.zig`) and the standalone `libx448decaf` C ABI (`src/c_api.zig`) executes one identical sequence of instruction addresses and one identical sequence of memory-access addresses across all 16 test secrets under bare-metal QEMU emulation.

## Usage

```sh
zig build ct-check
```

Requirements on the host:
- `qemu-system-arm`, `qemu-system-aarch64`, `qemu-system-x86_64`, `qemu-system-riscv64`
- QEMU TCG plugin headers (`qemu-plugin.h`) and GLib 2.0 headers (`glib.h`); pass `-Dct-include=<dir>` (repeatable) if installed in a non-standard prefix.

To pinpoint the exact PC or memory address where two traces diverge (and emit per-configuration `.elf` images under `zig-out/ct-trace/`):

```sh
zig build ct-check -Dct-diff=64,65
```

## Traced Operations & Matrix

Each of the **18 bare-metal configurations** (`thumb-cortex_m4`, `aarch64` `generic`/`apple_m1`/`neoverse_n1`, `x86_64` `x86_64`/`x86_64_v3`, `riscv64` `baseline_rv64` across `ReleaseFast`, `ReleaseSafe`, `ReleaseSmall`, and `-O0` `Debug`) runs **272 traced calls** (`17` groups × `16` secrets) and cross-checks every output byte-for-byte against the native host reference build:

1. `kp_from_seckey` — `KeyPair.fromSecretKey` (`1`, `2`, `l - 1`, `2^445`, all-8 / all-7 signed windows, `2^223`, `2^445 - 1`, pseudorandom)
2. `kp_from_seed_wide` — `KeyPair.fromSeedWide` (`1`, `2^896 - 1`, `l + 1`, `2^446`, pseudorandom 112-byte seeds)
3. `kp_tweak_add` — `KeyPair.tweakAdd` (secret `KeyPair` + secret `Tweak`, including the identity zero tweak `0`)
4. `kp_exchange` & `decaf_kp_exchange` — `KeyPair.exchange` and direct `exchangeKeyPair(&decaf448.KeyPair, ...)` (cached `public_key` constant-time verification + ECDH + SHAKE256, including self-DH `pk_self == peer_pk` alongside `<` and `>` key orderings)
5. `kp_validate_ops` — `KeyPair.validate`, `KeyPair.eql`, `KeyPair.ctSelect`, and `KeyPair.ctCondSwap` across secret key pairs and selector bits (`0` and `1`)
6. `kp_tampered_pk` — `KeyPair.exchange` with a tampered cached `public_key` matching secret `0`'s derived public key on bytes `0..55` and differing at byte `55` (catches any short-circuit prefix comparison on `sk * G`)
7. `kp_derive_key` — `KeyPair.deriveKey` (multi-block 200B context & multi-block 150B output)
8. `zig_exchange` — stateless `x448decaf.exchange` (includes self-DH and both lexicographic key orderings)
9. `zig_derive_key` — stateless `x448decaf.deriveKey` (multi-block)
10. `c_exchange` — `x448decaf_exchange` (secret `sk`, fixed `peer_pk`)
11. `c_exchange_varpeer` — `x448decaf_exchange` (fixed `sk`, 16 distinct valid `peer_pk` points)
12. `c_derive_key` — `x448decaf_derive_key` (multi-block)
13. `kp_zeroize` & `c_zeroize` — `KeyPair.zeroize`, `x448decaf.zeroize`, and `x448decaf_zeroize`
14. `control_leaky_branch` & `control_leaky_lookup` — deliberately secret-branching and secret-indexed positive controls that **must** diverge or `ct-analyze` fails the run.
