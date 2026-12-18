use core::fmt;
use core::str::FromStr;

use decaf448::{PublicKey, SECRET_KEY_LEN, SecretKey, Tweak, ct_eq, ct_is_zero, hex};
use x448decaf_ffi as ffi;

use crate::error::Result;

/// Default 32-byte (256-bit) symmetric shared key derived by [`crate::exchange`]
/// or [`KeyPair::exchange`].
///
/// Automatically wiped from memory on [`Drop`] (or explicitly via
/// [`SharedKey::zeroize`]), redacts its contents in [`fmt::Debug`], and compares
/// in constant time in [`PartialEq`] / [`Eq`] via [`decaf448::ct_eq`].
#[repr(transparent)]
#[derive(Clone)]
pub struct SharedKey(pub(crate) ffi::x448decaf_shared_key_t);

impl Drop for SharedKey {
    #[inline]
    fn drop(&mut self) {
        crate::zeroize(&mut self.0.bytes);
    }
}

impl SharedKey {
    /// Derived shared key byte length (`32`).
    pub const LEN: usize = ffi::X448DECAF_SHARED_KEY_LEN;

    /// Creates a zero-initialized [`SharedKey`] slot for direct FFI output.
    #[inline]
    pub(crate) const fn zeroed() -> Self {
        Self(ffi::x448decaf_shared_key_t {
            bytes: [0u8; Self::LEN],
        })
    }

    /// Borrows the underlying [`ffi::x448decaf_shared_key_t`] C ABI struct.
    #[inline]
    pub const fn as_ffi(&self) -> &ffi::x448decaf_shared_key_t {
        &self.0
    }

    /// Borrows the 32 derived key bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0.bytes
    }

    /// Returns a copy of the 32 derived key bytes.
    ///
    /// Callers are responsible for wiping the returned byte array when no longer needed
    /// (e.g., via [`crate::zeroize`]).
    #[inline]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0.bytes
    }

    /// Returns `true` if all 32 bytes are zero in constant time.
    #[inline]
    pub fn is_zero(&self) -> bool {
        ct_is_zero(&self.0.bytes)
    }

    /// Explicitly overwrites this shared key with zeros in memory.
    #[inline]
    pub fn zeroize(&mut self) {
        crate::zeroize(&mut self.0.bytes);
    }
}

impl PartialEq for SharedKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0.bytes, &other.0.bytes)
    }
}

impl Eq for SharedKey {}

impl fmt::Debug for SharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedKey([REDACTED])")
    }
}

impl fmt::LowerHex for SharedKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex::fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::UpperHex for SharedKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex::fmt_hex_upper(&self.0.bytes, f)
    }
}

impl AsRef<[u8]> for SharedKey {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl AsRef<[u8; SharedKey::LEN]> for SharedKey {
    #[inline]
    fn as_ref(&self) -> &[u8; SharedKey::LEN] {
        &self.0.bytes
    }
}

/// Validated Decaf448 key pair wrapping [`decaf448::KeyPair`] with
/// `x448decaf-v1` Diffie-Hellman key exchange and key derivation methods.
///
/// All key validation, wide-seed reduction, additive tweaking, constant-time
/// equality, debug redaction, and [`Drop`] zeroization are delegated directly
/// to [`decaf448::KeyPair`].
#[repr(transparent)]
#[derive(Clone, PartialEq, Eq)]
pub struct KeyPair(decaf448::KeyPair);

/// Naming alias matching [`decaf448::Keypair`].
pub type Keypair = KeyPair;

impl KeyPair {
    /// Wraps an existing [`decaf448::KeyPair`] with zero copying or re-derivation.
    #[inline]
    #[must_use]
    pub const fn from_decaf448(kp: decaf448::KeyPair) -> Self {
        Self(kp)
    }

    /// Borrows the underlying [`decaf448::KeyPair`].
    #[inline]
    #[must_use]
    pub const fn as_decaf448(&self) -> &decaf448::KeyPair {
        &self.0
    }

    /// Unwraps this key pair into its underlying [`decaf448::KeyPair`].
    #[inline]
    #[must_use]
    pub fn into_decaf448(self) -> decaf448::KeyPair {
        self.0
    }

    /// Constructs a [`KeyPair`] from an already-validated [`SecretKey`],
    /// deriving `pk = sk * G` in constant time.
    #[inline]
    #[must_use]
    pub fn from_secret_key(sk: SecretKey) -> Self {
        Self(decaf448::KeyPair::from_secret_key(sk))
    }

    /// Validates 56 canonical little-endian secret key bytes in `[1, l - 1]`
    /// and derives the corresponding [`KeyPair`].
    #[inline]
    pub fn from_bytes(bytes: [u8; SECRET_KEY_LEN]) -> Result<Self> {
        Ok(Self(decaf448::KeyPair::from_bytes(bytes)?))
    }

    /// Validates 56 canonical little-endian secret key bytes in `[1, l - 1]`
    /// and derives the corresponding [`KeyPair`].
    #[inline]
    pub fn from_secret_key_bytes(bytes: [u8; SECRET_KEY_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }

    /// Validates a 56-byte slice as a canonical secret key and derives its [`KeyPair`].
    #[inline]
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        Ok(Self(decaf448::KeyPair::from_slice(slice)?))
    }

    /// Validates a 56-byte slice as a canonical secret key and derives its [`KeyPair`].
    #[inline]
    pub fn from_secret_key_slice(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }

    /// Derives a [`KeyPair`] by reducing 112 uniform seed bytes modulo `l`
    /// (RFC 9496 §5.4 wide scalar reduction).
    #[inline]
    pub fn from_bytes_wide(wide: &[u8; SecretKey::WIDE_LEN]) -> Result<Self> {
        Ok(Self(decaf448::KeyPair::from_bytes_wide(wide)?))
    }

    /// Derives a [`KeyPair`] from a 112-byte uniform seed slice.
    #[inline]
    pub fn from_slice_wide(slice: &[u8]) -> Result<Self> {
        Ok(Self(decaf448::KeyPair::from_slice_wide(slice)?))
    }

    /// Borrows the validated [`SecretKey`].
    #[inline]
    #[must_use]
    pub const fn secret_key(&self) -> &SecretKey {
        self.0.secret_key()
    }

    /// Borrows the immutably derived [`PublicKey`].
    #[inline]
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        self.0.public_key()
    }

    /// Consumes this [`KeyPair`] and returns `(SecretKey, PublicKey)` without copying the secret key.
    #[inline]
    #[must_use]
    pub fn into_parts(self) -> (SecretKey, PublicKey) {
        self.0.into_parts()
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peer_pk` and
    /// returns a 32-byte [`SharedKey`].
    #[inline]
    pub fn exchange(&self, peer_pk: &PublicKey, context: &[u8]) -> Result<SharedKey> {
        crate::exchange(self.0.secret_key(), peer_pk, context)
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peer_pk` and
    /// fills `out` (`out.len() >= 1`) with SHAKE256 key material.
    #[inline]
    pub fn derive_key(&self, peer_pk: &PublicKey, context: &[u8], out: &mut [u8]) -> Result<()> {
        crate::derive_key(self.0.secret_key(), peer_pk, context, out)
    }

    /// Returns a new additively tweaked key pair `(sk + tweak mod l, pk + tweak * G)`.
    #[inline]
    pub fn tweak_add(&self, tweak: &Tweak) -> Result<Self> {
        Ok(Self(self.0.tweak_add(tweak)?))
    }

    /// Consumes and immediately wipes the secret key bytes in memory.
    #[inline]
    pub fn zeroize(self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for KeyPair {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl From<decaf448::KeyPair> for KeyPair {
    #[inline]
    fn from(kp: decaf448::KeyPair) -> Self {
        Self(kp)
    }
}

impl From<KeyPair> for decaf448::KeyPair {
    #[inline]
    fn from(kp: KeyPair) -> Self {
        kp.0
    }
}

impl AsRef<decaf448::KeyPair> for KeyPair {
    #[inline]
    fn as_ref(&self) -> &decaf448::KeyPair {
        &self.0
    }
}

impl From<SecretKey> for KeyPair {
    #[inline]
    fn from(sk: SecretKey) -> Self {
        Self::from_secret_key(sk)
    }
}

impl From<&SecretKey> for KeyPair {
    #[inline]
    fn from(sk: &SecretKey) -> Self {
        Self(decaf448::KeyPair::from(sk))
    }
}

impl FromStr for KeyPair {
    type Err = crate::Error;

    #[inline]
    fn from_str(s: &str) -> Result<Self> {
        Ok(Self(decaf448::KeyPair::from_str(s)?))
    }
}

impl TryFrom<[u8; SECRET_KEY_LEN]> for KeyPair {
    type Error = crate::Error;

    #[inline]
    fn try_from(bytes: [u8; SECRET_KEY_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8; SECRET_KEY_LEN]> for KeyPair {
    type Error = crate::Error;

    #[inline]
    fn try_from(bytes: &[u8; SECRET_KEY_LEN]) -> Result<Self> {
        Ok(Self(decaf448::KeyPair::try_from(bytes)?))
    }
}

impl TryFrom<&[u8]> for KeyPair {
    type Error = crate::Error;

    #[inline]
    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}
