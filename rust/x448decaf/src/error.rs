use core::fmt;

/// Result alias for `x448decaf` operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors returned by `x448decaf-v1` key exchange, key derivation, and key-pair operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// Secret key is zero or not canonical (`>= l`).
    InvalidSecretKey,
    /// Peer public key is not a valid canonical non-identity RFC 9496 Decaf448 encoding.
    InvalidPublicKey,
    /// Requested derived output length is zero.
    InvalidOutputLength,
    /// Computed Diffie-Hellman shared point equaled the identity element.
    IdentitySharedSecret,
    /// An underlying [`decaf448`] key or tweaking operation failed.
    Decaf448(decaf448::Error),
}

impl From<decaf448::Error> for Error {
    #[inline]
    fn from(err: decaf448::Error) -> Self {
        Self::Decaf448(err)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretKey => f.write_str("invalid X448-Decaf secret key (zero or >= l)"),
            Self::InvalidPublicKey => {
                f.write_str("invalid X448-Decaf peer public key (invalid encoding or identity)")
            }
            Self::InvalidOutputLength => {
                f.write_str("invalid derived key output length (must be at least 1 byte)")
            }
            Self::IdentitySharedSecret => {
                f.write_str("computed Diffie-Hellman shared point equaled the identity element")
            }
            Self::Decaf448(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Decaf448(err) => Some(err),
            _ => None,
        }
    }
}
