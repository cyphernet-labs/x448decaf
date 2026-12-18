# Multi-Language Release & Publishing Guide (`x448decaf`)

This repository distributes **X448-Decaf (`x448decaf-v1`)** (`libx448decaf`) across **Zig**, **C/C++**, **Rust (`crates.io`)**, **Python (`PyPI`)**, **Swift 6 (`Swift Package Registry` / `Swift Package Index`)**, **JavaScript & TypeScript (`npm` via WebAssembly)**, **Kotlin / JVM 22+ (`Maven Central Portal` via Project Panama FFM)**, **Go (`pkg.go.dev`)**, and **Flutter & Dart (`pub.dev` via `code_assets`)**.

All higher-level language bindings share a single cryptographic source of truth—the freestanding Zig core in `src/` and C ABI in `include/x448decaf.h`—reuse key types directly from [`decaf448`](https://github.com/cyphernet-labs/decaf448.zig), and provide precompiled native/Wasm artifacts so **downstream consumers never need Zig installed**.

---

## 1. Pre-Release Verification Matrix

Run all language test suites from the repository root before cutting a release tag:

```sh
# 1. Core Zig + C ABI + ARM Cortex-M4 freestanding check
zig build test
zig build test -Doptimize=ReleaseFast
zig build check-embedded -Doptimize=ReleaseFast

# 2. Rust crates (`#![no_std]` + full workspace tests)
cargo check --manifest-path rust/Cargo.toml --workspace --no-default-features
cargo test  --manifest-path rust/Cargo.toml --workspace --all-features

# 3. Python (`abi3` PyO3/Maturin package)
(cd python && uv tool run maturin develop --uv && .venv/bin/python -m pytest tests/ -v)

# 4. Go 1.24+ (dynamic Zig FFI + zero-Zig static 6-platform Go module)
./go/scripts/test.sh
./go/scripts/package.sh --host-only

# 5. Flutter & Dart (`code_assets` FFI + zero-Zig 12-platform `pub.dev` bundle)
./flutter/scripts/test.sh
./flutter/scripts/package.sh --host-only

# 6. Swift 6 package + zero-Zig `.artifactbundle` verification
(cd swift && swift test)
./swift/scripts/package.sh --host-only

# 7. Kotlin / JVM 22+ (Project Panama FFM + 6-platform Maven Central bundle)
./kotlin/scripts/test.sh
./kotlin/scripts/package-maven.sh --host-only

# 8. JavaScript / TypeScript (`wasm32-freestanding` ESM package)
(cd js && npm test && npm pack --dry-run)
```

---

## 2. Publishing Each Ecosystem Package

> Publish the corresponding `decaf448` `0.2.0` ecosystem package first so registry dependency resolution succeeds for downstream consumers.

### A. Zig (`build.zig.zon`) & C Static Library

Tag the release (`git tag -s v0.2.0`) and publish a source archive on GitHub Releases. Downstream Zig projects fetch the release tarball with `zig fetch --save https://github.com/cyphernet-labs/x448decaf/archive/refs/tags/v0.2.0.tar.gz` and import `"x448decaf"`.

### B. Rust (`crates.io` — `x448decaf-ffi` & `x448decaf`)

Publish `x448decaf-ffi` first (it vendors Zig sources during `cargo package` via its `zig/` symlinks), followed by `x448decaf`:

```sh
cargo publish --manifest-path rust/x448decaf-ffi/Cargo.toml
cargo publish --manifest-path rust/x448decaf/Cargo.toml
```

### C. Python (`PyPI` — `x448decaf`)

Build `abi3-py39` wheels and an sdist via `maturin` and upload with `twine` or `maturin publish`:

```sh
cd python
uv tool run maturin build --release --sdist --out dist
uv tool run twine upload dist/*
```

### D. Swift 6 (Swift Package Registry SE-0292 & Swift Package Index)

`./swift/scripts/package.sh` cross-compiles all **9 Apple & Linux targets** (`macos-arm64`, `macos-x86_64`, `ios-arm64`, `ios-arm64-simulator`, `ios-x86_64-simulator`, `linux-x86_64-gnu`, `linux-aarch64-gnu`, `linux-x86_64-musl`, `linux-aarch64-musl`) into `Artifacts/_CX448Decaf.artifactbundle` and stages a standalone, symlink-free package with zero `.unsafeFlags`:

```sh
./swift/scripts/package.sh --version 0.2.0

# Publish to an SE-0292 Swift Package Registry:
swift package-registry publish cyphernet.x448decaf 0.2.0 \
    --package-path swift/dist/x448decaf \
    --metadata-path swift/dist/x448decaf/package-metadata.json
```

### E. JavaScript / TypeScript (`npm` — `x448decaf`)

`npm publish` automatically runs `prepack` (`js/scripts/prepare-pack.js`), compiling a stripped zero-import `wasm32-freestanding` binary into `js/wasm/x448decaf.wasm` and copying the root `LICENSE`:

```sh
cd js
npm pack --dry-run
npm publish --access public
```

### F. Kotlin / JVM 22+ (`Maven Central Portal` — `io.cyphernet:x448decaf`)

`./kotlin/scripts/package-maven.sh` cross-compiles freestanding native shared libraries for all **6 64-bit desktop/server JVM platforms** (`macos-aarch64`, `macos-x86_64`, `linux-x86_64`, `linux-aarch64`, `windows-x86_64`, `windows-aarch64`), compiles the Kotlin classes (`-Werror -jvm-target 22`), generates `-sources.jar`, `-javadoc.jar`, `.pom` (declaring `io.cyphernet:decaf448`), MD5/SHA-1/SHA-256/SHA-512 checksums, optional detached GPG `.asc` signatures (`--sign`), and zips a Sonatype Central Portal deployment bundle:

```sh
./kotlin/scripts/package-maven.sh --version 0.2.0 --sign --gpg-key <YOUR_GPG_KEY_ID>
# Upload kotlin/dist/x448decaf-0.2.0-central-bundle.zip to https://central.sonatype.com
```

### G. Go (`pkg.go.dev` — `github.com/cyphernet-labs/x448decaf/go`)

`./go/scripts/package.sh` cross-compiles freestanding zero-`libc` static `libx448decaf.a` archives for all **6 64-bit Go platforms** (`darwin_arm64`, `darwin_amd64`, `linux_amd64`, `linux_arm64`, `windows_amd64`, `windows_arm64`) and stages a standalone, symlink-free Go module whose `#cgo` directives link `libx448decaf.a` statically by default (requiring zero Zig for `go get` consumers):

```sh
./go/scripts/package.sh --version 0.2.0
# Commit the staged `go/dist/x448decaf` contents to a release branch/tag `go/v0.2.0`
```

### H. Flutter & Dart (`pub.dev` — `x448decaf`)

`./flutter/scripts/package.sh` cross-compiles prebuilt `libx448decaf` `CodeAsset` binaries across all **12 Android, iOS, macOS, Linux, and Windows** targets (`macos-arm64`, `macos-x64`, `ios-arm64`, `ios-arm64-simulator`, `ios-x64-simulator`, `android-arm64`, `android-arm`, `android-x64`, `linux-x64`, `linux-arm64`, `windows-x64`, `windows-arm64`) and stages a standalone symlink-free package:

```sh
./flutter/scripts/package.sh --version 0.2.0 --out-dir /tmp/x448decaf-flutter
dart pub publish -C /tmp/x448decaf-flutter
```
