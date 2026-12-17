# `x448decaf` Benchmarks (`v0.1.0` vs `v0.2.0`)

Native microbenchmarks (`bench/bench.zig`) and cross-language bindings benchmarks measuring the impact of upgrading `deps/decaf448` from `v0.1.0` (`fb9713c0`) to `v0.2.0` (`ce0dab7a`).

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
| `KeyPair.fromSecretKey (56B)` | 1,000 | 524.23 us | **35.47 us** | **14.78x** | 28,191 ops/s |
| `KeyPair.fromSeedWide (112B)` | 1,000 | 527.77 us | **35.60 us** | **14.82x** | 28,088 ops/s |
| `KeyPair.tweakAdd (56B)` | 1,000 | 552.69 us | **44.20 us** | **12.50x** | 22,626 ops/s |
| `exchange (32B, empty ctx)` | 500 | 1,094.83 us | **135.13 us** | **8.10x** | 7,400 ops/s |
| `KeyPair.exchange (32B, 32B ctx)` | 500 | 1,090.80 us | **134.94 us** | **8.08x** | 7,411 ops/s |
| `deriveKey (64B, 32B ctx)` | 500 | 1,093.24 us | **137.47 us** | **7.95x** | 7,274 ops/s |
| `deriveKey (256B, 128B ctx)` | 500 | 1,100.35 us | **135.97 us** | **8.09x** | 7,355 ops/s |

### 2. Rust Bindings (`x448decaf` + `decaf448` C FFI, `--release`)

| Operation | Iters | `v0.1.0` Median | `v0.2.0` Median | Speedup | `v0.2.0` Throughput |
| --- | ---: | ---: | ---: | ---: | ---: |
| `KeyPair::from_secret_key_bytes` | 500 | 521.78 us | **35.26 us** | **14.80x** | 28,361 ops/s |
| `KeyPair::from_bytes_wide (112B)` | 500 | 521.98 us | **35.57 us** | **14.67x** | 28,110 ops/s |
| `KeyPair::tweak_add (56B)` | 500 | 546.04 us | **43.94 us** | **12.43x** | 22,758 ops/s |
| `exchange (32B, empty ctx)` | 300 | 1,081.92 us | **134.20 us** | **8.06x** | 7,452 ops/s |
| `KeyPair::exchange (32B, 32B ctx)` | 300 | 1,084.75 us | **133.82 us** | **8.11x** | 7,473 ops/s |
| `derive_key (64B, 32B ctx)` | 300 | 1,090.35 us | **134.05 us** | **8.13x** | 7,460 ops/s |

### 3. Python Package (`x448decaf` PyO3 `abi3-py39` `--release` wheel, CPython `3.12.13`)

| Operation | Iters | `v0.1.0` Median | `v0.2.0` Median | Speedup | `v0.2.0` Throughput |
| --- | ---: | ---: | ---: | ---: | ---: |
| `KeyPair.from_secret_key (56B)` | 400 | 543.83 us | **35.57 us** | **15.29x** | 28,110 ops/s |
| `KeyPair.from_bytes_wide (112B)` | 400 | 545.72 us | **35.41 us** | **15.41x** | 28,242 ops/s |
| `KeyPair.tweak_add (56B)` | 400 | 569.67 us | **44.02 us** | **12.94x** | 22,720 ops/s |
| `exchange (32B, empty ctx)` | 250 | 1,142.99 us | **144.88 us** | **7.89x** | 6,902 ops/s |
| `KeyPair.exchange (32B, 32B ctx)` | 250 | 1,137.83 us | **143.27 us** | **7.94x** | 6,980 ops/s |
| `derive_key (64B, 32B ctx)` | 250 | 1,143.55 us | **142.35 us** | **8.03x** | 7,025 ops/s |

---

## Why `v0.2.0` Is 8x–15x Faster

Every `x448decaf-v1` key exchange performs `1x Element.decode`, `1x Element.scalarMul`, `1x Element.scalarMulBase`, `2x Element.encode`, and SHAKE256 transcript derivation:

- **2-lane limb-pair Goldilocks field arithmetic (`decaf448` `v0.2.0`)**: Replaces serial radix-$2^{28}$ propagation with schoolbook convolution over 8 limb pairs in $\mathbb{Z}[\phi]/(\phi^2 - \phi - 1)$ ($\phi = 2^{224}$) and parallel two-hop carry folding (`u32 * u32 -> u64` only, zero `u128`).
- **Signed 4-bit fixed-window scalar multiplication**: `Element.scalarMulBase` uses a `comptime`-precomputed `[8][8]AffinePoint` radix-$2^{56}$ comb table (`52` doublings + `112` mixed additions, cutting keypair derivation ~15x), and `Element.scalarMul` uses an 8-entry stack `CachedPoint` table (`444` projective doublings + `112` cached additions) with `ctMask` / `ctBarrierU32` volatile barriers and unconditional linear scans across all 8 entries.
