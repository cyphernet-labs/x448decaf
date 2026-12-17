"""X448-Decaf (`x448decaf-v1`) prime-order Elliptic Curve Diffie-Hellman key exchange over RFC 9496 Decaf448 and SHAKE256."""

from decaf448 import (
    Decaf448Error,
    InvalidPublicKeyError,
    InvalidSecretKeyError,
    InvalidTweakError,
    PublicKey,
    SecretKey,
    Tweak,
)

from ._x448decaf import (
    DOMAIN_TAG,
    SHARED_KEY_LEN,
    KeyPair,
    SharedKey,
    X448DecafError,
    derive_key,
    exchange,
)

__version__ = "0.2.0"

__all__ = [
    "DOMAIN_TAG",
    "SHARED_KEY_LEN",
    "Decaf448Error",
    "InvalidPublicKeyError",
    "InvalidSecretKeyError",
    "InvalidTweakError",
    "KeyPair",
    "PublicKey",
    "SecretKey",
    "SharedKey",
    "Tweak",
    "X448DecafError",
    "__version__",
    "derive_key",
    "exchange",
]
