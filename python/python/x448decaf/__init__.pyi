from types import TracebackType
from typing import ClassVar, Optional, Type, Union

import decaf448
from decaf448 import (
    PUBLIC_KEY_LEN as PUBLIC_KEY_LEN,
    SECRET_KEY_LEN as SECRET_KEY_LEN,
    TWEAK_LEN as TWEAK_LEN,
    WIDE_SCALAR_LEN as WIDE_SCALAR_LEN,
    Decaf448Error as Decaf448Error,
    InvalidPublicKeyError as InvalidPublicKeyError,
    InvalidSecretKeyError as InvalidSecretKeyError,
    InvalidTweakError as InvalidTweakError,
    PublicKey as PublicKey,
    SecretKey as SecretKey,
    Tweak as Tweak,
    ct_eq as ct_eq,
    ct_is_zero as ct_is_zero,
    order_public_keys as order_public_keys,
    zeroize as zeroize,
)

__version__: str
DOMAIN_TAG: str
SHARED_KEY_LEN: int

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

BytesLike = Union[bytes, bytearray, memoryview]

class X448DecafError(Decaf448Error): ...

class SharedKey:
    LEN: ClassVar[int]
    def to_bytes(self) -> bytes: ...
    def to_hex(self) -> str: ...
    def is_zero(self) -> bool: ...
    def zeroize(self) -> None: ...
    def __enter__(self) -> SharedKey: ...
    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ) -> None: ...
    def __bytes__(self) -> bytes: ...
    def __len__(self) -> int: ...
    def __repr__(self) -> str: ...
    def __eq__(self, other: object) -> bool: ...
    def __ne__(self, other: object) -> bool: ...

class KeyPair:
    @classmethod
    def from_secret_key(cls, sk: Union[SecretKey, BytesLike]) -> KeyPair: ...
    @classmethod
    def from_decaf(cls, kp: Union[decaf448.KeyPair, KeyPair]) -> KeyPair: ...
    @classmethod
    def from_bytes(cls, data: BytesLike) -> KeyPair: ...
    @classmethod
    def from_bytes_wide(cls, data: BytesLike) -> KeyPair: ...
    @classmethod
    def from_wide_bytes(cls, data: BytesLike) -> KeyPair: ...
    @classmethod
    def from_hex(cls, hex_str: str) -> KeyPair: ...
    def to_decaf(self) -> decaf448.KeyPair: ...
    def secret_key(self) -> SecretKey: ...
    def public_key(self) -> PublicKey: ...
    def exchange(
        self,
        peer_pk: Union[PublicKey, BytesLike],
        context: BytesLike = b"",
    ) -> SharedKey: ...
    def derive_key(
        self,
        peer_pk: Union[PublicKey, BytesLike],
        length: int,
        context: BytesLike = b"",
    ) -> bytes: ...
    def tweak_add(self, tweak: Union[Tweak, BytesLike]) -> KeyPair: ...
    def clone(self) -> KeyPair: ...
    def zeroize(self) -> None: ...
    def __enter__(self) -> KeyPair: ...
    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ) -> None: ...
    def __repr__(self) -> str: ...
    def __eq__(self, other: object) -> bool: ...
    def __ne__(self, other: object) -> bool: ...

Keypair = KeyPair

def exchange(
    sk: Union[SecretKey, BytesLike],
    peer_pk: Union[PublicKey, BytesLike],
    context: BytesLike = b"",
) -> SharedKey: ...

def derive_key(
    sk: Union[SecretKey, BytesLike],
    peer_pk: Union[PublicKey, BytesLike],
    length: int,
    context: BytesLike = b"",
) -> bytes: ...

def exchange_keypair(
    kp: Union[decaf448.KeyPair, KeyPair],
    peer_pk: Union[PublicKey, BytesLike],
    context: BytesLike = b"",
) -> SharedKey: ...

def derive_keypair(
    kp: Union[decaf448.KeyPair, KeyPair],
    peer_pk: Union[PublicKey, BytesLike],
    length: int,
    context: BytesLike = b"",
) -> bytes: ...
