# `x448decaf` Benchmarks (`v0.1.0` vs `v0.2.0`)

Native microbenchmarks (`bench/bench.zig`) and cross-language bindings benchmarks measuring the impact of upgrading `deps/decaf448` from `v0.1.0` (`fb9713c0`) to `v0.2.0` (`f6d9863b`) and reusing shared `decaf448` constant-time primitives and zero-copy FFI wrappers.

## Running the Native Zig Benchmark Suite

```sh
zig build bench -Doptimize=ReleaseFast
```

Each benchmark runs warmup iterations followed by **7 timed trials** using `std.Io.Timestamp` (`.awake`) and `std.mem.doNotOptimizeAway` barriers, reporting **median latency**, **mean latency**, and **throughput (`ops/s`)**.

---

## Measured Results (`aarch64-macos`, Zig `0.17.1`, Rust `1.100.1`, CPython `3.12.13`)

### 1. Native Zig Core (`zig build bench -Doptimize=ReleaseFast`)

| Operation | Iters | `v0.1.0` Median | `v0.2.0` Median | Speedup | `v0.2.0` Throughput |
| --- | ---: | ---: | ---: | ---: | ---: |
| `KeyPair.fromSecretKey (56B)` | 1,000 | 524.23 us | **35.21 us** | **14.89x** | 28,404 ops/s |
| `KeyPair.fromSeedWide (112B)` | 1,000 | 527.77 us | **35.29 us** | **14.96x** | 28,340 ops/s |
| `KeyPair.tweakAdd (56B)` | 1,000 | 552.69 us | **35.43 us** | **15.60x** | 28,226 ops/s |
| `exchange (32B, empty ctx)` | 500 | 1,094.83 us | **133.89 us** | **8.18x** | 7,469 ops/s |
| `KeyPair.exchange (32B, 32B ctx)` | 500 | 1,090.80 us | **133.69 us** | **8.16x** | 7,480 ops/s |
| `deriveKey (64B, 32B ctx)` | 500 | 1,093.24 us | **133.70 us** | **8.18x** | 7,479 ops/s |
| `deriveKey (256B, 128B ctx)` | 500 | 1,100.35 us | **134.31 us** | **8.19x** | 7,445 ops/s |

### 2. Rust Bindings (`x448decaf` + `decaf448` zero-copy `as_ffi()` C FFI, `--release`)

| Operation | Iters | `v0.1.0` Median | `v0.2.0` Median | Speedup | `v0.2.0` Throughput |
| --- | ---: | ---: | ---: | ---: | ---: |
| `KeyPair::from_secret_key_bytes` | 500 | 521.78 us | **34.82 us** | **14.99x** | 28,716 ops/s |
| `KeyPair::from_bytes_wide (112B)` | 500 | 521.98 us | **34.70 us** | **15.04x** | 28,817 ops/s |
| `KeyPair::tweak_add (56B)` | 500 | 546.04 us | **43.01 us** | **12.70x** | 23,250 ops/s |
| `exchange (32B, empty ctx)` | 300 | 1,081.92 us | **131.92 us** | **8.20x** | 7,581 ops/s |
| `KeyPair::exchange (32B, 32B ctx)` | 300 | 1,084.75 us | **132.27 us** | **8.20x** | 7,560 ops/s |
| `derive_key (64B, 32B ctx)` | 300 | 1,090.35 us | **132.77 us** | **8.21x** | 7,532 ops/s |

### 3. Python Package (`x448decaf` PyO3 `abi3-py39` `--release` wheel, CPython `3.12.13`)

| Operation | Iters | `v0.1.0` Median | `v0.2.0` Median | Speedup | `v0.2.0` Throughput |
| --- | ---: | ---: | ---: | ---: | ---: |
| `KeyPair.from_secret_key (56B)` | 400 | 543.83 us | **35.06 us** | **15.51x** | 28,519 ops/s |
| `KeyPair.from_bytes_wide (112B)` | 400 | 545.72 us | **34.93 us** | **15.62x** | 28,628 ops/s |
| `KeyPair.tweak_add (56B)` | 400 | 569.67 us | **43.17 us** | **13.20x** | 23,163 ops/s |
| `exchange (32B, empty ctx)` | 250 | 1,142.99 us | **141.33 us** | **8.09x** | 7,076 ops/s |
| `KeyPair.exchange (32B, 32B ctx)` | 250 | 1,137.83 us | **139.03 us** | **8.18x** | 7,193 ops/s |
| `derive_key (64B, 32B ctx)` | 250 | 1,143.55 us | **140.46 us** | **8.14x** | 7,120 ops/s |

---

## Why `v0.2.0` Is 8x–16x Faster

Every `x448decaf-v1` key exchange performs `1x Element.decode`, `1x Element.scalarMul`, `1x Element.scalarMulBase`, `2x Element.encode`, and SHAKE256 transcript derivation:

- **2-lane limb-pair Goldilocks field arithmetic (`decaf448` `v0.2.0`)**: Replaces serial radix-$2^{28}$ propagation with schoolbook convolution over 8 limb pairs in $\mathbb{Z}[\phi]/(\phi^2 - \phi - 1)$ ($\phi = 2^{224}$) and parallel two-hop carry folding (`u32 * u32 -> u64` only, zero `u128`).
- **Signed 4-bit fixed-window scalar multiplication**: `Element.scalarMulBase` uses a `comptime`-precomputed `[8][8]AffinePoint` radix-$2^{56}$ comb table (`52` doublings + `112` mixed additions, cutting keypair derivation and single-pass `KeyPair.tweakAdd` ~15x–15.6x), and `Element.scalarMul` uses an 8-entry stack `CachedPoint` table (`444` projective doublings + `112` cached additions) with `ctMask` / `ctBarrierU32` volatile barriers and unconditional linear scans across all 8 entries.
- **Single-pass SHAKE256 header & zero-copy Rust FFI**: Assembles the 196-byte fixed transcript header in one `usize`-aligned buffer (`decaf448.orderPublicKeys` + `decaf448.wipeAligned`) and passes `SecretKey::as_ffi()` / `PublicKey::as_ffi()` directly across the Rust C ABI boundary without staging extra stack copies.
