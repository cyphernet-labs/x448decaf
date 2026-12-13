//! Low-level `no_std` FFI bindings to the freestanding `libx448decaf` C ABI
//! (`include/x448decaf.h` / `src/c_api.zig`) implementing **X448-Decaf (`x448decaf-v1`)**.
//!
//! Reuses `decaf448_seckey_t` and `decaf448_pubkey_t` directly from [`decaf448_ffi`]
//! and exports strictly the three `x448decaf_*` symbols so `libx448decaf.a` links
//! cleanly alongside `libdecaf448.a` with zero symbol collisions.
//!
//! For a safe, idiomatic `no_std` Rust API with automatic secret zeroization on
//! drop, redacted `Debug` formatting, and constant-time equality, use the
//! high-level `x448decaf` crate instead.

#![no_std]
#![allow(non_camel_case_types)]
#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::{c_int, c_void};

pub use decaf448_ffi::{
    DECAF448_PUBKEY_LEN, DECAF448_SCALAR_LEN, decaf448_pubkey_t, decaf448_seckey_t,
};

/// Default derived shared key length in bytes (`32`).
pub const X448DECAF_SHARED_KEY_LEN: usize = 32;

/// Status and error code type returned by `libx448decaf` C API functions.
pub type x448decaf_status_t = c_int;

/// Operation succeeded.
pub const X448DECAF_OK: x448decaf_status_t = 0;

/// A required pointer argument was `NULL`.
pub const X448DECAF_ERR_NULL_PTR: x448decaf_status_t = -1;

/// Secret key is zero or not canonical (`>= l`).
pub const X448DECAF_ERR_INVALID_SECRET_KEY: x448decaf_status_t = -2;

/// Peer public key is not a valid canonical non-identity RFC 9496 encoding.
pub const X448DECAF_ERR_INVALID_PUBLIC_KEY: x448decaf_status_t = -3;

/// Requested output length is zero.
pub const X448DECAF_ERR_INVALID_OUTPUT_LEN: x448decaf_status_t = -4;

/// Computed DH shared point equaled the identity element.
pub const X448DECAF_ERR_IDENTITY_SECRET: x448decaf_status_t = -5;

/// Default 32-byte derived symmetric shared key (`x448decaf_shared_key_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct x448decaf_shared_key_t {
    pub bytes: [u8; X448DECAF_SHARED_KEY_LEN],
}

impl Default for x448decaf_shared_key_t {
    #[inline]
    fn default() -> Self {
        Self {
            bytes: [0u8; X448DECAF_SHARED_KEY_LEN],
        }
    }
}

const _: () = {
    assert!(X448DECAF_SHARED_KEY_LEN == 32);
    assert!(DECAF448_SCALAR_LEN == 56);
    assert!(DECAF448_PUBKEY_LEN == 56);
    assert!(core::mem::size_of::<x448decaf_shared_key_t>() == 32);
    assert!(core::mem::align_of::<x448decaf_shared_key_t>() == 1);
    assert!(core::mem::offset_of!(x448decaf_shared_key_t, bytes) == 0);
    assert!(core::mem::size_of::<decaf448_seckey_t>() == 56);
    assert!(core::mem::align_of::<decaf448_seckey_t>() == 1);
    assert!(core::mem::offset_of!(decaf448_seckey_t, bytes) == 0);
    assert!(core::mem::size_of::<decaf448_pubkey_t>() == 56);
    assert!(core::mem::align_of::<decaf448_pubkey_t>() == 1);
    assert!(core::mem::offset_of!(decaf448_pubkey_t, bytes) == 0);
};

unsafe extern "C" {
    /// Performs a symmetric `x448decaf-v1` key exchange and writes a 32-byte
    /// derived shared key to `out`.
    ///
    /// Always derives `pk_self = sk * G` internally. Safe when `out` overlaps
    /// `sk`, `peer_pk`, and/or `context`. Leaves `out` untouched on error.
    /// `context` may be `NULL` only when `context_len == 0`.
    pub fn x448decaf_exchange(
        out: *mut x448decaf_shared_key_t,
        sk: *const decaf448_seckey_t,
        peer_pk: *const decaf448_pubkey_t,
        context: *const u8,
        context_len: usize,
    ) -> c_int;

    /// Performs a symmetric `x448decaf-v1` key exchange and writes `out_len`
    /// bytes (`out_len >= 1`) of domain-separated SHAKE256 key material to `out`.
    ///
    /// Safe when `out` overlaps `sk`, `peer_pk`, and/or `context`. Leaves `out`
    /// untouched on error. `context` may be `NULL` only when `context_len == 0`.
    pub fn x448decaf_derive_key(
        out: *mut u8,
        out_len: usize,
        sk: *const decaf448_seckey_t,
        peer_pk: *const decaf448_pubkey_t,
        context: *const u8,
        context_len: usize,
    ) -> c_int;

    /// Overwrites `len` bytes starting at `ptr` with zeros in a manner resistant
    /// to compiler dead-store elimination. Safe no-op when `ptr` is `NULL` or `len == 0`.
    pub fn x448decaf_zeroize(ptr: *mut c_void, len: usize);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr;

    fn seckey_from_u8(v: u8) -> decaf448_seckey_t {
        let mut sk = decaf448_seckey_t::default();
        sk.bytes[0] = v;
        sk
    }

    #[test]
    fn ffi_null_and_length_guards_leave_output_untouched() {
        let sk2 = seckey_from_u8(2);
        let sk3 = seckey_from_u8(3);
        let mut pk3 = decaf448_pubkey_t::default();
        unsafe {
            assert_eq!(
                decaf448_ffi::decaf448_pubkey_from_seckey(&mut pk3, &sk3),
                decaf448_ffi::DECAF448_OK
            );
        }

        let ctx = b"ctx";
        let sentinel32 = [0xA5u8; 32];
        let mut out_ex = x448decaf_shared_key_t { bytes: sentinel32 };
        let sentinel48 = [0x5Au8; 48];
        let mut out_dk = sentinel48;

        unsafe {
            assert_eq!(
                x448decaf_exchange(ptr::null_mut(), &sk2, &pk3, ctx.as_ptr(), ctx.len()),
                X448DECAF_ERR_NULL_PTR
            );
            assert_eq!(
                x448decaf_exchange(&mut out_ex, ptr::null(), &pk3, ctx.as_ptr(), ctx.len()),
                X448DECAF_ERR_NULL_PTR
            );
            assert_eq!(out_ex.bytes, sentinel32);
            assert_eq!(
                x448decaf_exchange(&mut out_ex, &sk2, ptr::null(), ctx.as_ptr(), ctx.len()),
                X448DECAF_ERR_NULL_PTR
            );
            assert_eq!(out_ex.bytes, sentinel32);
            assert_eq!(
                x448decaf_exchange(&mut out_ex, &sk2, &pk3, ptr::null(), 1),
                X448DECAF_ERR_NULL_PTR
            );
            assert_eq!(out_ex.bytes, sentinel32);

            assert_eq!(
                x448decaf_derive_key(ptr::null_mut(), 32, &sk2, &pk3, ctx.as_ptr(), ctx.len()),
                X448DECAF_ERR_NULL_PTR
            );
            assert_eq!(
                x448decaf_derive_key(
                    out_dk.as_mut_ptr(),
                    32,
                    ptr::null(),
                    &pk3,
                    ctx.as_ptr(),
                    ctx.len()
                ),
                X448DECAF_ERR_NULL_PTR
            );
            assert_eq!(out_dk, sentinel48);
            assert_eq!(
                x448decaf_derive_key(
                    out_dk.as_mut_ptr(),
                    32,
                    &sk2,
                    ptr::null(),
                    ctx.as_ptr(),
                    ctx.len()
                ),
                X448DECAF_ERR_NULL_PTR
            );
            assert_eq!(out_dk, sentinel48);
            assert_eq!(
                x448decaf_derive_key(out_dk.as_mut_ptr(), 32, &sk2, &pk3, ptr::null(), 1),
                X448DECAF_ERR_NULL_PTR
            );
            assert_eq!(out_dk, sentinel48);

            assert_eq!(
                x448decaf_derive_key(out_dk.as_mut_ptr(), 0, &sk2, &pk3, ptr::null(), 0),
                X448DECAF_ERR_INVALID_OUTPUT_LEN
            );
            assert_eq!(out_dk, sentinel48);

            // Invalid secret/public keys return exact status codes and leave output untouched.
            let zero_sk = decaf448_seckey_t::default();
            let zero_pk = decaf448_pubkey_t::default();
            assert_eq!(
                x448decaf_exchange(&mut out_ex, &zero_sk, &pk3, ptr::null(), 0),
                X448DECAF_ERR_INVALID_SECRET_KEY
            );
            assert_eq!(out_ex.bytes, sentinel32);
            assert_eq!(
                x448decaf_exchange(&mut out_ex, &sk2, &zero_pk, ptr::null(), 0),
                X448DECAF_ERR_INVALID_PUBLIC_KEY
            );
            assert_eq!(out_ex.bytes, sentinel32);

            x448decaf_zeroize(ptr::null_mut(), 0);
            x448decaf_zeroize(ptr::null_mut(), 32);
        }
    }

    #[test]
    fn ffi_dual_archive_exchange_vector_and_zeroize() {
        let sk2 = seckey_from_u8(2);
        let sk3 = seckey_from_u8(3);
        let mut pk2 = decaf448_pubkey_t::default();
        let mut pk3 = decaf448_pubkey_t::default();
        let mut out_ab = x448decaf_shared_key_t::default();
        let mut out_ba = x448decaf_shared_key_t::default();
        let mut out_dk = [0u8; 32];

        // Anchored x448decaf-v1 Vector 1: sk_A = 2, sk_B = 3, ctx = "", out_len = 32.
        const EXPECTED_V1: [u8; 32] = [
            0xa6, 0x77, 0x4e, 0xd1, 0x47, 0x9e, 0x7c, 0xef, 0xaa, 0x8b, 0x01, 0xd1, 0xe1, 0xc7,
            0x30, 0x91, 0x6a, 0x3d, 0x7e, 0x75, 0xb0, 0x56, 0x12, 0xc6, 0xd5, 0xb4, 0x27, 0x47,
            0x30, 0x82, 0xc7, 0xd9,
        ];

        unsafe {
            assert_eq!(
                decaf448_ffi::decaf448_pubkey_from_seckey(&mut pk2, &sk2),
                decaf448_ffi::DECAF448_OK
            );
            assert_eq!(
                decaf448_ffi::decaf448_pubkey_from_seckey(&mut pk3, &sk3),
                decaf448_ffi::DECAF448_OK
            );

            assert_eq!(
                x448decaf_exchange(&mut out_ab, &sk2, &pk3, ptr::null(), 0),
                X448DECAF_OK
            );
            assert_eq!(
                x448decaf_exchange(&mut out_ba, &sk3, &pk2, b"".as_ptr(), 0),
                X448DECAF_OK
            );
            assert_eq!(
                x448decaf_derive_key(
                    out_dk.as_mut_ptr(),
                    out_dk.len(),
                    &sk2,
                    &pk3,
                    ptr::null(),
                    0
                ),
                X448DECAF_OK
            );

            assert_eq!(out_ab.bytes, EXPECTED_V1);
            assert_eq!(out_ba.bytes, EXPECTED_V1);
            assert_eq!(out_dk, EXPECTED_V1);

            x448decaf_zeroize(
                (&raw mut out_ab).cast::<c_void>(),
                core::mem::size_of_val(&out_ab),
            );
            assert_eq!(out_ab.bytes, [0u8; 32]);
        }
    }
}
