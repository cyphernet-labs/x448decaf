from typing import ClassVar, Union

from decaf448 import (
    Decaf448Error as Decaf448Error,
    InvalidPublicKeyError as InvalidPublicKeyError,
    InvalidSecretKeyError as InvalidSecretKeyError,
    InvalidTweakError as InvalidTweakError,
    PublicKey as PublicKey,
    SecretKey as SecretKey,
    Tweak as Tweak,
)

__version__: str
DOMAIN_TAG: str
SHARED_KEY_LEN: int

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

BytesLike = Union[bytes, bytearray, memoryview]

class X448DecafError(Decaf448Error): ...

class SharedKey:
    LEN: ClassVar[int]
    def to_bytes(self) -> bytes: ...
    def to_hex(self) -> str: ...
    def is_zero(self) -> bool: ...
    def zeroize(self) -> None: ...
    def __bytes__(self) -> bytes: ...
    def __len__(self) -> int: ...
    def __repr__(self) -> str: ...
    def __eq__(self, other: object) -> bool: ...
    def __ne__(self, other: object) -> bool: ...

class KeyPair:
    @classmethod
    def from_secret_key(cls, sk: Union[SecretKey, BytesLike]) -> KeyPair: ...
    @classmethod
    def from_bytes_wide(cls, data: BytesLike) -> KeyPair: ...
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
    def zeroize(self) -> None: ...
    def __repr__(self) -> str: ...
    def __eq__(self, other: object) -> bool: ...
    def __ne__(self, other: object) -> bool: ...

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
