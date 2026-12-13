use core::fmt;

use decaf448::{PublicKey, SecretKey, Tweak};
use x448decaf_ffi as ffi;

use crate::ct::{self, ct_eq_32, ct_is_zero_32, fmt_hex};
use crate::error::Result;

/// Default 32-byte (256-bit) symmetric shared key derived by [`crate::exchange`]
/// or [`KeyPair::exchange`].
///
/// Automatically wiped from memory on [`Drop`] (or explicitly via
/// [`SharedKey::zeroize`]), redacts its contents in [`fmt::Debug`], and compares
/// in constant time in [`PartialEq`] / [`Eq`].
#[derive(Clone)]
pub struct SharedKey(pub(crate) ffi::x448decaf_shared_key_t);

impl Drop for SharedKey {
    #[inline]
    fn drop(&mut self) {
        ct::zeroize(&mut self.0.bytes);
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
        ct_is_zero_32(&self.0.bytes)
    }

    /// Explicitly overwrites this shared key with zeros in memory.
    #[inline]
    pub fn zeroize(&mut self) {
        ct::zeroize(&mut self.0.bytes);
    }
}

impl PartialEq for SharedKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq_32(&self.0.bytes, &other.0.bytes)
    }
}

impl Eq for SharedKey {}

impl fmt::Debug for SharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedKey([REDACTED])")
    }
}

impl fmt::LowerHex for SharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, false, f)
    }
}

impl fmt::UpperHex for SharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, true, f)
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

/// Validated Decaf448 key pair bundling a [`SecretKey`] with its immutably
/// derived [`PublicKey`] (`pk = sk * G`).
///
/// Both fields are private and exposed only through immutable accessors so
/// callers cannot mutate `public_key` out of sync with `secret_key`. The secret
/// key is automatically wiped from memory on [`Drop`] (via [`SecretKey`]'s
/// `Drop` implementation) or immediately via [`KeyPair::zeroize`], and
/// [`fmt::Debug`] redacts the secret key.
#[derive(Clone)]
pub struct KeyPair {
    sk: SecretKey,
    pk: PublicKey,
}

impl KeyPair {
    /// Constructs a [`KeyPair`] from an already-validated [`SecretKey`],
    /// deriving `pk = sk * G` in constant time.
    #[inline]
    pub fn from_secret_key(sk: SecretKey) -> Self {
        let pk = sk.public_key();
        Self { sk, pk }
    }

    /// Validates 56 canonical little-endian secret key bytes in `[1, l - 1]`
    /// and derives the corresponding [`KeyPair`].
    ///
    /// Wipes the stack argument copy before returning. Returns
    /// [`crate::Error::Decaf448`] wrapping [`decaf448::Error::InvalidSecretKey`]
    /// if `bytes == 0` or `bytes >= l`.
    pub fn from_secret_key_bytes(mut bytes: [u8; SecretKey::LEN]) -> Result<Self> {
        let res = SecretKey::from_bytes(bytes);
        ct::zeroize(&mut bytes);
        Ok(Self::from_secret_key(res?))
    }

    /// Validates a 56-byte slice as a canonical secret key and derives its [`KeyPair`].
    pub fn from_secret_key_slice(slice: &[u8]) -> Result<Self> {
        let sk = SecretKey::from_slice(slice)?;
        Ok(Self::from_secret_key(sk))
    }

    /// Derives a [`KeyPair`] by reducing 112 uniform seed bytes modulo `l`
    /// (RFC 9496 §5.4 wide scalar reduction).
    ///
    /// Returns [`crate::Error::Decaf448`] wrapping [`decaf448::Error::InvalidSecretKey`]
    /// if the reduced scalar equals `0 mod l`.
    pub fn from_bytes_wide(wide: &[u8; SecretKey::WIDE_LEN]) -> Result<Self> {
        let sk = SecretKey::from_bytes_wide(wide)?;
        Ok(Self::from_secret_key(sk))
    }

    /// Derives a [`KeyPair`] from a 112-byte uniform seed slice.
    pub fn from_slice_wide(slice: &[u8]) -> Result<Self> {
        let sk = SecretKey::from_slice_wide(slice)?;
        Ok(Self::from_secret_key(sk))
    }

    /// Borrows the validated [`SecretKey`].
    #[inline]
    pub const fn secret_key(&self) -> &SecretKey {
        &self.sk
    }

    /// Borrows the immutably derived [`PublicKey`].
    #[inline]
    pub const fn public_key(&self) -> &PublicKey {
        &self.pk
    }

    /// Consumes this [`KeyPair`] and returns `(SecretKey, PublicKey)` without copying the secret key.
    #[inline]
    pub fn into_parts(self) -> (SecretKey, PublicKey) {
        (self.sk, self.pk)
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peer_pk` and
    /// returns a 32-byte [`SharedKey`].
    #[inline]
    pub fn exchange(&self, peer_pk: &PublicKey, context: &[u8]) -> Result<SharedKey> {
        crate::exchange(&self.sk, peer_pk, context)
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peer_pk` and
    /// fills `out` (`out.len() >= 1`) with SHAKE256 key material.
    #[inline]
    pub fn derive_key(&self, peer_pk: &PublicKey, context: &[u8], out: &mut [u8]) -> Result<()> {
        crate::derive_key(&self.sk, peer_pk, context, out)
    }

    /// Returns a new additively tweaked key pair `(sk + tweak mod l, pk + tweak * G)`.
    ///
    /// Preserves the homomorphism invariant `new_kp.public_key() == &new_kp.secret_key().public_key()`
    /// and wipes intermediate secret key material automatically if either step fails.
    pub fn tweak_add(&self, tweak: &Tweak) -> Result<Self> {
        let new_sk = self.sk.tweak_add(tweak)?;
        let new_pk = self.pk.tweak_add(tweak)?;
        Ok(Self {
            sk: new_sk,
            pk: new_pk,
        })
    }

    /// Consumes and immediately wipes the secret key bytes in memory.
    #[inline]
    pub fn zeroize(self) {
        self.sk.zeroize();
    }
}

impl From<SecretKey> for KeyPair {
    #[inline]
    fn from(sk: SecretKey) -> Self {
        Self::from_secret_key(sk)
    }
}

impl PartialEq for KeyPair {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        let sk_eq = self.sk == other.sk;
        let pk_eq = self.pk == other.pk;
        sk_eq & pk_eq
    }
}

impl Eq for KeyPair {}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("secret_key", &self.sk)
            .field("public_key", &self.pk)
            .finish()
    }
}
