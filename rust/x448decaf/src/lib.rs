//! High-level, `no_std`-compatible Rust bindings for **X448-Decaf (`x448decaf-v1`)** —
//! a minimal, prime-order, cofactor-free Elliptic Curve Diffie-Hellman (ECDH)
//! key exchange library built directly on RFC 9496 **Decaf448** ([`decaf448`])
//! and **SHAKE256**.
//!
//! Backed by the auditable, freestanding Zig implementation in `libx448decaf`
//! via [`x448decaf_ffi`], reusing [`decaf448::SecretKey`], [`decaf448::PublicKey`],
//! and [`decaf448::Tweak`] directly so `libdecaf448.a` and `libx448decaf.a` link
//! together with zero duplicate key types and zero symbol collisions.
//!
//! # Protocol Summary (`x448decaf-v1`)
//!
//! Given a validated secret key `sk` in `[1, l - 1]`, a peer public key `peer_pk != I`,
//! an optional `context`, and a requested output length `out_len >= 1`:
//! 1. Derive local public key `pk_self = sk * G` and compute constant-time `S = sk * peer_pk`
//!    (rejecting `S == I`).
//! 2. Sort `(pk_self, peer_pk)` lexicographically by unsigned byte order into `(pk_lo, pk_hi)`
//!    so peers share a single role-free API.
//! 3. Squeeze `out_len` bytes from SHAKE256 over the injective framing:
//!    `"x448decaf-v1" || S.encode() || pk_lo || pk_hi || u64_le(out_len) || u64_le(context.len()) || context`.
//!
//! Raw 56-byte shared curve points are never exposed. Distinct output lengths
//! produce cryptographically independent streams (never prefixes of one another).
//!
//! # Security & Embedded Notes
//!
//! - **Constant-time secret arithmetic**: Scalar multiplication runs in constant time via
//!   `decaf448`, public-key ordering is branchless, and [`SharedKey`] compares in constant time.
//! - **Zero-copy FFI & memory hygiene**: [`SecretKey::as_ffi`] and [`PublicKey::as_ffi`] are
//!   passed directly by pointer into `libx448decaf` without staging extra secret copies on the
//!   Rust stack. [`SharedKey`], [`KeyPair`] (via [`SecretKey`]), and `exchange`'s internal
//!   [`SharedKey`] buffer on error are wiped via volatile writes (`x448decaf_zeroize`).
//!   Caller-provided [`derive_key`] output buffers are left unmodified on error.
//!   `x448decaf`-owned temporaries inside `libx448decaf` (`Scalar`, `Element` buffers, raw
//!   `S.encode()`, transcript header, and the full `Shake256` struct) are also wiped.
//!   Compiler ABI parameter copies and popped internal callee frames inside `decaf448` and
//!   Zig's `std.crypto` SHAKE256/Keccak implementation cannot be guaranteed wiped.
//! - **`#![no_std]` & zero heap allocation**: Compiles with `--no-default-features` without
//!   `std` or `alloc`.
//! - **Embedded stack usage (ARM Cortex-M4, `thumb-freestanding-none`)**: Measured full-call-chain
//!   peak stack depth in `libx448decaf.a` is ~10.71 KiB (`10968 B`, `ReleaseFast`) and ~15.83 KiB
//!   (`16208 B`, `ReleaseSmall`), governed by upstream `decaf448` `v0.2.0`'s signed-window
//!   `Element.scalarMul` (`10108 B` in `ReleaseFast`) plus `860 B` of `x448decaf`-owned call frames.
//!
//! # Example
//!
//! ```
//! use x448decaf::{KeyPair, Tweak, exchange};
//!
//! let mut seed_a = [0u8; 112];
//! seed_a[0] = 7;
//! let mut seed_b = [0u8; 112];
//! seed_b[0] = 11;
//!
//! let alice = KeyPair::from_bytes_wide(&seed_a)?;
//! let bob = KeyPair::from_bytes_wide(&seed_b)?;
//!
//! let shared_ab = alice.exchange(bob.public_key(), b"session-v1")?;
//! let shared_ba = exchange(bob.secret_key(), alice.public_key(), b"session-v1")?;
//! assert_eq!(shared_ab, shared_ba);
//!
//! // Homomorphic additive key tweaking interoperability:
//! let tweak = Tweak::from_bytes_wide(&[0x42u8; 112]);
//! let alice_tweaked = alice.tweak_add(&tweak)?;
//! let alice_pk_tweaked = alice.public_key().tweak_add(&tweak)?;
//! assert_eq!(
//!     alice_tweaked.exchange(bob.public_key(), b"tweaked")?,
//!     bob.exchange(&alice_pk_tweaked, b"tweaked")?,
//! );
//! # Ok::<(), x448decaf::Error>(())
//! ```

#![no_std]
#![deny(missing_docs, unsafe_op_in_unsafe_fn)]

#[cfg(feature = "std")]
extern crate std;

pub use decaf448::{
    self, ELEMENT_LEN, Element, PUBLIC_KEY_LEN, PublicKey, SCALAR_LEN, SECRET_KEY_LEN, Scalar,
    SecretKey, TWEAK_LEN, Tweak, WIDE_SCALAR_LEN, ct_eq, ct_is_zero, order_public_keys,
    sort_public_keys,
};
pub use x448decaf_ffi as ffi;

mod error;
mod keypair;

pub use crate::error::{Error, Result};
pub use crate::keypair::{KeyPair, Keypair, SharedKey};

use core::ffi::{c_int, c_void};
use core::ptr;

const _: () = {
    use core::mem::{align_of, size_of};
    assert!(size_of::<SharedKey>() == size_of::<ffi::x448decaf_shared_key_t>());
    assert!(align_of::<SharedKey>() == align_of::<ffi::x448decaf_shared_key_t>());
    assert!(size_of::<KeyPair>() == size_of::<decaf448::KeyPair>());
    assert!(align_of::<KeyPair>() == align_of::<decaf448::KeyPair>());
};

/// Domain separation tag absorbed as the prefix of every `x448decaf-v1` transcript.
pub const DOMAIN_TAG: &str = "x448decaf-v1";

/// Default derived shared key length in bytes (`32` bytes / 256 bits).
pub const SHARED_KEY_LEN: usize = ffi::X448DECAF_SHARED_KEY_LEN;

/// Securely overwrites all bytes in `buf` with zeros using a compiler-barriered
/// wipe (`x448decaf_zeroize`) resistant to dead-store elimination.
///
/// Useful for wiping caller-owned buffers filled by [`derive_key`] or copied
/// via [`SharedKey::to_bytes`]. Safe no-op on empty slices.
#[inline]
pub fn zeroize(buf: &mut [u8]) {
    if !buf.is_empty() {
        // SAFETY: `buf.as_mut_ptr()` is valid for `buf.len()` writable bytes.
        unsafe {
            ffi::x448decaf_zeroize(buf.as_mut_ptr().cast::<c_void>(), buf.len());
        }
    }
}

#[inline]
fn context_ptr_len(context: &[u8]) -> (*const u8, usize) {
    if context.is_empty() {
        (ptr::null(), 0)
    } else {
        (context.as_ptr(), context.len())
    }
}

#[inline]
fn status_to_result(rc: c_int) -> Result<()> {
    match rc {
        ffi::X448DECAF_OK => Ok(()),
        ffi::X448DECAF_ERR_INVALID_SECRET_KEY => Err(Error::InvalidSecretKey),
        ffi::X448DECAF_ERR_INVALID_PUBLIC_KEY => Err(Error::InvalidPublicKey),
        ffi::X448DECAF_ERR_INVALID_OUTPUT_LEN => Err(Error::InvalidOutputLength),
        ffi::X448DECAF_ERR_IDENTITY_SECRET => Err(Error::IdentitySharedSecret),
        _ => {
            debug_assert!(false, "unexpected x448decaf FFI status code: {rc}");
            Err(Error::IdentitySharedSecret)
        }
    }
}

/// Performs a symmetric `x448decaf-v1` key exchange and returns a 32-byte [`SharedKey`].
///
/// Always derives `pk_self = sk * G` internally so both public keys are authentically
/// bound into the SHAKE256 transcript. Passes `sk.as_ffi()` and `peer_pk.as_ffi()`
/// directly by pointer without stack-staging secret copies, and wipes the output
/// buffer on error.
pub fn exchange(sk: &SecretKey, peer_pk: &PublicKey, context: &[u8]) -> Result<SharedKey> {
    let (ctx_ptr, ctx_len) = context_ptr_len(context);
    let mut out = SharedKey::zeroed();

    // SAFETY: `out.0`, `sk.as_ffi()`, and `peer_pk.as_ffi()` are valid initialized
    // `#[repr(C)]` structs; `ctx_ptr` is valid for `ctx_len` readable bytes or null
    // when `ctx_len == 0`.
    let rc = unsafe {
        ffi::x448decaf_exchange(&mut out.0, sk.as_ffi(), peer_pk.as_ffi(), ctx_ptr, ctx_len)
    };

    // If `status_to_result` returns `Err`, `out` is dropped immediately and
    // `SharedKey::drop` wipes `out.0.bytes` via `x448decaf_zeroize`.
    status_to_result(rc)?;
    Ok(out)
}

/// Performs a symmetric `x448decaf-v1` key exchange and fills `out` (`out.len() >= 1`)
/// with domain-separated SHAKE256 key material.
///
/// Distinct `out.len()` values are bound into the transcript via `u64_le(out.len())`
/// and produce cryptographically independent streams (never prefixes of one another).
///
/// Returns [`Error::InvalidOutputLength`] if `out.is_empty()`. If the underlying FFI
/// call fails on a non-empty buffer, `out` is left unmodified.
/// Callers should wipe `out` via [`zeroize`] once the derived key material is no longer needed.
pub fn derive_key(
    sk: &SecretKey,
    peer_pk: &PublicKey,
    context: &[u8],
    out: &mut [u8],
) -> Result<()> {
    if out.is_empty() {
        return Err(Error::InvalidOutputLength);
    }

    let (ctx_ptr, ctx_len) = context_ptr_len(context);

    // SAFETY: `out.as_mut_ptr()` is valid for `out.len()` writable bytes;
    // `sk.as_ffi()` and `peer_pk.as_ffi()` are valid initialized `#[repr(C)]` structs;
    // `ctx_ptr` is valid for `ctx_len` readable bytes or null when `ctx_len == 0`.
    let rc = unsafe {
        ffi::x448decaf_derive_key(
            out.as_mut_ptr(),
            out.len(),
            sk.as_ffi(),
            peer_pk.as_ffi(),
            ctx_ptr,
            ctx_len,
        )
    };

    status_to_result(rc)
}

/// Performs a symmetric `x448decaf-v1` key exchange directly on a shared [`decaf448::KeyPair`].
#[inline]
pub fn exchange_keypair(
    kp: &decaf448::KeyPair,
    peer_pk: &PublicKey,
    context: &[u8],
) -> Result<SharedKey> {
    exchange(kp.secret_key(), peer_pk, context)
}

/// Performs a symmetric `x448decaf-v1` key derivation directly on a shared [`decaf448::KeyPair`].
#[inline]
pub fn derive_keypair(
    kp: &decaf448::KeyPair,
    peer_pk: &PublicKey,
    context: &[u8],
    out: &mut [u8],
) -> Result<()> {
    derive_key(kp.secret_key(), peer_pk, context, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_ffi_error_mapping_leaves_output_untouched() {
        let mut sk2 = ffi::decaf448_seckey_t::default();
        sk2.bytes[0] = 2;
        let sk3 = SecretKey::from_bytes({
            let mut b = [0u8; 56];
            b[0] = 3;
            b
        })
        .unwrap();
        let pk3 = sk3.public_key();
        let ctx = b"ctx";

        // Invalid secret key -> InvalidSecretKey and `out` remains untouched.
        let zero_sk = ffi::decaf448_seckey_t::default();
        let mut out_ex = ffi::x448decaf_shared_key_t {
            bytes: [0xA5u8; 32],
        };
        let rc_ex = unsafe {
            ffi::x448decaf_exchange(&mut out_ex, &zero_sk, pk3.as_ffi(), ctx.as_ptr(), ctx.len())
        };
        assert_eq!(status_to_result(rc_ex), Err(Error::InvalidSecretKey));
        assert_eq!(out_ex.bytes, [0xA5u8; 32]);

        let mut out = [0xA5u8; 48];
        let rc_dk = unsafe {
            ffi::x448decaf_derive_key(
                out.as_mut_ptr(),
                out.len(),
                &zero_sk,
                pk3.as_ffi(),
                ctx.as_ptr(),
                ctx.len(),
            )
        };
        assert_eq!(status_to_result(rc_dk), Err(Error::InvalidSecretKey));
        assert_eq!(out, [0xA5u8; 48]);

        // Invalid public key (identity) -> InvalidPublicKey and `out` remains untouched.
        let identity_pk = ffi::decaf448_pubkey_t::default();
        let mut out = [0x5Au8; 32];
        let rc_pk = unsafe {
            ffi::x448decaf_derive_key(
                out.as_mut_ptr(),
                out.len(),
                &sk2,
                &identity_pk,
                ctx.as_ptr(),
                ctx.len(),
            )
        };
        assert_eq!(status_to_result(rc_pk), Err(Error::InvalidPublicKey));
        assert_eq!(out, [0x5Au8; 32]);
    }

    #[test]
    fn status_code_mapping_covers_all_variants() {
        assert_eq!(status_to_result(ffi::X448DECAF_OK), Ok(()));
        assert_eq!(
            status_to_result(ffi::X448DECAF_ERR_INVALID_SECRET_KEY),
            Err(Error::InvalidSecretKey)
        );
        assert_eq!(
            status_to_result(ffi::X448DECAF_ERR_INVALID_PUBLIC_KEY),
            Err(Error::InvalidPublicKey)
        );
        assert_eq!(
            status_to_result(ffi::X448DECAF_ERR_INVALID_OUTPUT_LEN),
            Err(Error::InvalidOutputLength)
        );
        assert_eq!(
            status_to_result(ffi::X448DECAF_ERR_IDENTITY_SECRET),
            Err(Error::IdentitySharedSecret)
        );
    }
}
