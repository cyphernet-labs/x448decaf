use core::ffi::c_void;
use core::fmt;
use core::ptr;

use x448decaf_ffi as ffi;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Securely overwrites all bytes in `buf` with zeros using a compiler-barriered
/// wipe (`x448decaf_zeroize`) resistant to dead-store elimination.
#[inline]
pub(crate) fn zeroize(buf: &mut [u8]) {
    if !buf.is_empty() {
        // SAFETY: `buf.as_mut_ptr()` is valid for `buf.len()` writable bytes.
        unsafe {
            ffi::x448decaf_zeroize(buf.as_mut_ptr().cast::<c_void>(), buf.len());
        }
    }
}

/// Compares two 32-byte arrays in constant time without short-circuit branching.
#[inline]
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    // SAFETY: `diff` is a valid initialized local `u8`; volatile read prevents
    // the optimizer from turning the loop into a short-circuit comparison.
    let barrier = unsafe { ptr::read_volatile(&raw const diff) };
    barrier == 0
}

/// Checks whether a 32-byte array is all zeros in constant time.
#[inline]
pub(crate) fn ct_is_zero_32(a: &[u8; 32]) -> bool {
    let mut acc: u8 = 0;
    let mut i = 0;
    while i < 32 {
        acc |= a[i];
        i += 1;
    }
    // SAFETY: `acc` is a valid initialized local `u8`.
    let barrier = unsafe { ptr::read_volatile(&raw const acc) };
    barrier == 0
}

/// Formats a byte slice as lowercase or uppercase hexadecimal without allocation.
pub(crate) fn fmt_hex(bytes: &[u8], upper: bool, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let table = if upper { HEX_UPPER } else { HEX_LOWER };
    let mut buf = [0u8; 2];
    for &byte in bytes {
        buf[0] = table[(byte >> 4) as usize];
        buf[1] = table[(byte & 0x0f) as usize];
        // SAFETY: `buf` contains exclusively ASCII hex digits.
        let s = unsafe { core::str::from_utf8_unchecked(&buf) };
        f.write_str(s)?;
    }
    Ok(())
}

/// Stack-staged C ABI secret key wrapper that unconditionally wipes its buffer on [`Drop`].
pub(crate) struct StackSeckey(ffi::decaf448_seckey_t);

impl StackSeckey {
    /// Creates a zero-initialized stack slot so secret bytes can be copied
    /// directly into place without an intermediate move copy.
    #[inline]
    pub(crate) const fn zeroed() -> Self {
        Self(ffi::decaf448_seckey_t {
            bytes: [0u8; ffi::DECAF448_SCALAR_LEN],
        })
    }

    /// Copies secret key bytes directly into this stack slot.
    #[inline]
    pub(crate) fn copy_from_bytes(&mut self, bytes: &[u8; ffi::DECAF448_SCALAR_LEN]) {
        self.0.bytes.copy_from_slice(bytes);
    }

    /// Returns a C ABI pointer to the staged `decaf448_seckey_t`.
    #[inline]
    pub(crate) const fn as_ptr(&self) -> *const ffi::decaf448_seckey_t {
        &self.0
    }
}

impl Drop for StackSeckey {
    #[inline]
    fn drop(&mut self) {
        zeroize(&mut self.0.bytes);
    }
}
