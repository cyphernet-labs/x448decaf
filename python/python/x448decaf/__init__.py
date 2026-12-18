"""X448-Decaf (`x448decaf-v1`) prime-order Elliptic Curve Diffie-Hellman key exchange over RFC 9496 Decaf448 and SHAKE256."""

from decaf448 import (
    PUBLIC_KEY_LEN,
    SECRET_KEY_LEN,
    TWEAK_LEN,
    WIDE_SCALAR_LEN,
    Decaf448Error,
    InvalidPublicKeyError,
    InvalidSecretKeyError,
    InvalidTweakError,
    PublicKey,
    SecretKey,
    Tweak,
    ct_eq,
    ct_is_zero,
    order_public_keys,
    zeroize,
)

from ._x448decaf import (
    DOMAIN_TAG,
    SHARED_KEY_LEN,
    KeyPair,
    SharedKey,
    X448DecafError,
    derive_key,
    derive_keypair,
    exchange,
    exchange_keypair,
)

Keypair = KeyPair

__version__ = "0.2.0"

__all__ = [
    "DOMAIN_TAG",
    "PUBLIC_KEY_LEN",
    "SECRET_KEY_LEN",
    "SHARED_KEY_LEN",
    "TWEAK_LEN",
    "WIDE_SCALAR_LEN",
    "Decaf448Error",
    "InvalidPublicKeyError",
    "InvalidSecretKeyError",
    "InvalidTweakError",
    "KeyPair",
    "Keypair",
    "PublicKey",
    "SecretKey",
    "SharedKey",
    "Tweak",
    "X448DecafError",
    "__version__",
    "ct_eq",
    "ct_is_zero",
    "derive_key",
    "derive_keypair",
    "exchange",
    "exchange_keypair",
    "order_public_keys",
    "zeroize",
]
