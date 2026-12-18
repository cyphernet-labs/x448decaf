import hashlib
import struct
import pytest

import decaf448
import x448decaf
from decaf448 import (
    Decaf448Error,
    Element,
    InvalidPublicKeyError,
    InvalidSecretKeyError,
    InvalidTweakError,
    PublicKey,
    Scalar,
    SecretKey,
    Tweak,
)
from x448decaf import (
    DOMAIN_TAG,
    SHARED_KEY_LEN,
    KeyPair,
    SharedKey,
    X448DecafError,
    derive_key,
    exchange,
)

GROUP_ORDER_L = (
    2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
)
FIELD_PRIME_P = 2**448 - 2**224 - 1


def hex_bytes(expected_len: int, s: str) -> bytes:
    cleaned = "".join(s.split())
    assert len(cleaned) == expected_len * 2
    return bytes.fromhex(cleaned)


def scalar_from_u8(v: int) -> bytes:
    return bytes([v]) + b"\x00" * 55


def deterministic_seed(mul_step: int, add_bias: int) -> bytes:
    return bytes((i * mul_step + add_bias) & 0xFF for i in range(112))


def deterministic_scalar_bytes(mul_step: int, add_bias: int, msb: int) -> bytes:
    return bytes((i * mul_step + add_bias) & 0xFF for i in range(55)) + bytes([msb])


def reference_kdf(
    s_bytes: bytes,
    pk_a: bytes,
    pk_b: bytes,
    out_len: int,
    context: bytes = b"",
) -> bytes:
    pk_lo, pk_hi = (pk_a, pk_b) if pk_a <= pk_b else (pk_b, pk_a)
    transcript = (
        b"x448decaf-v1"
        + s_bytes
        + pk_lo
        + pk_hi
        + struct.pack("<QQ", out_len, len(context))
        + context
    )
    return hashlib.shake_256(transcript).digest(out_len)


# RFC 9496 Appendix B.1 generator multiples.
RFC9496_B1 = hex_bytes(
    56,
    "66666666 66666666 66666666 66666666 66666666 66666666 66666666"
    "33333333 33333333 33333333 33333333 33333333 33333333 33333333",
)
RFC9496_B2 = hex_bytes(
    56,
    "c898eb4f 87f97c56 4c6fd61f c7e49689 314a1f81 8ec85eeb 3bd5514a"
    "c816d387 78f69ef3 47a89fca 817e66de fdedce17 8c7cc709 b2116e75",
)
RFC9496_B3 = hex_bytes(
    56,
    "a0c09bf2 ba7208fd a0f4bfe3 d0f5b29a 54301230 6d43831b 5adc6fe7"
    "f8596fa3 08763db1 5468323b 11cf6e4a eb8c18fe 44678f44 545a69bc",
)
RFC9496_B5 = hex_bytes(
    56,
    "1c5bbecf 4741dfaa e79db72d face00ea aac502c2 060934b6 eaaeca6a"
    "20bd3da9 e0be8777 f7d02033 d1b15884 232281a4 1fc7f80e ed04af5e",
)
RFC9496_B6 = hex_bytes(
    56,
    "86ff0182 d40f7f9e db786251 5821bd67 bfd6165a 3c44de95 d7df79b8"
    "779ccf64 60e3c68b 70c16aaa 280f2d7b 3f22d745 b97a8990 6cfc476c",
)
RFC9496_B9 = hex_bytes(
    56,
    "20d41d85 a18d5657 a2964032 1563bbd0 4c2ffbd0 a37a7ba4 3a4f7d26"
    "3ce26faf 4e1f74f9 f4b590c6 9229ae57 1fe37fa6 39b5b8eb 48bd9a55",
)
RFC9496_B15 = hex_bytes(
    56,
    "841981c3 bfeec3f6 0cfeca75 d9d8dc17 f46cf010 6f2422b5 9aec580a"
    "58f34227 2e3a5e57 5a055ddb 051390c5 4c24c6ec b1e0aceb 075f6056",
)

# All 21 invalid RFC 9496 Appendix B.2 encodings.
RFC9496_B2_INVALID = [
    # Non-canonical field encodings (>= p).
    hex_bytes(56, "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex_bytes(56, "86fcc721 2bd4a0b9 80928666 dc28c444 a605ef38 e09fb569 e28d4443 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex_bytes(56, "866d54bd 4c4ff41a 55d4eefd beca73cb d653c7bd 3135b383 708ec0bd ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex_bytes(56, "4a380ccd ab9c8636 4a89e77a 464d64f9 157538cf dfa686ad c0d5ece4 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex_bytes(56, "f22d9d4c 945dd44d 11e0b1d3 d3d358d9 59b4844d 83b08c44 e659d79f ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex_bytes(56, "8cdffc68 1aa99e9c 818c8ef4 c3808b58 e86acdef 1ab68c84 77af185b ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex_bytes(56, "0e1c12ac 7b5920ef fbd044e8 97c57634 e2d05b5c 27f8fa3d f8a086a1 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    # Negative field elements (LSB == 1).
    hex_bytes(56, "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795"),
    hex_bytes(56, "455d3802 38434ab7 40a56267 f4f46b7d 2eb2dd8e e905e51d 7b0ae8a6 cb2bae50 1e67df34 ab21fa45 946068c9 f233939b 1d9521a9 98b7cb93"),
    hex_bytes(56, "810b1d8e 8bf3a9c0 23294bbf d3d905a9 7531709b dc0f4239 0feedd70 10f77e98 686d400c 9c86ed25 0ceecd9d e0a18888 ffecda0f 4ea1c60d"),
    hex_bytes(56, "d3af9cc4 1be0e5de 83c0c627 3bedcb93 51970110 044a9a41 c7b9b226 7cdb9d7b f4dc9c2f db8bed32 87818460 4f1d9944 305a8df4 274ce301"),
    hex_bytes(56, "9312bcab 09009e43 30ff89c4 bc1e9e00 0d863efc 3c863d3b 6c507a40 fd2cdefd e1bf0892 b4b5ed97 80b91ed1 398fb4a7 344c605a a5efda74"),
    hex_bytes(56, "53d11bce 9e62a29d 63ed82ae 93761bdd 76e38c21 e2822d6e bee5eb1c 5b8a03ea f9df749e 2490eda9 d8ac27d1 f71150de 93668074 d18d1c3a"),
    hex_bytes(56, "697c1aed 3cd88585 15d4be8a c158b229 fe184d79 cb2b06e4 9210a6f3 a7cd537b cd9bd390 d96c4ab6 a4406da5 d9364072 6285370c fa95df80"),
    # Non-square x^2.
    hex_bytes(56, "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0"),
    hex_bytes(56, "8ca37ee2 b15693f0 6e910cf4 3c4e32f1 d5551dda 8b1e48cb 6ddd55e4 40dbc7b2 96b60191 9a4e4069 f59239ca 247ff693 f7daa42f 086122b1"),
    hex_bytes(56, "982c0ec7 f43d9f97 c0a74b36 db0abd9c a6bfb981 23a90782 787242c8 a523cdc7 6df14a91 0d544711 27e7662a 1059201f 902940cd 39d57af5"),
    hex_bytes(56, "baa9ab82 d07ca282 b968a911 a6c3728d 74bf2fe2 58901925 787f03ee 4be7e3cb 6684fd1b cfe5071a 9a974ad2 49a4aaa8 ca812642 16c68574"),
    hex_bytes(56, "2ed9ffe2 ded67a37 2b181ac5 24996402 c4297062 9db03f5e 8636cbaf 6074b523 d154a7a8 c4472c4c 353ab88c d6fec7da 7780834c c5bd5242"),
    hex_bytes(56, "f063769e 4241e76d 815800e4 933a3a14 4327a30e c40758ad 3723a788 388399f7 b3f5d45b 6351eb8e ddefda7d 5bff4ee9 20d338a8 b89d8b63"),
    hex_bytes(56, "5a0104f1 f55d152c eb68bc13 81824998 91d90ee8 f09b4003 8ccc1e07 cb621fd4 62f781d0 45732a4f 0bda73f0 b2acf943 55424ff0 388d4b9c"),
]


def test_constants_reexports_and_exception_hierarchy() -> None:
    assert x448decaf.__version__ == "0.2.0"
    assert DOMAIN_TAG == "x448decaf-v1"
    assert SHARED_KEY_LEN == 32
    assert SharedKey.LEN == 32

    # Shared decaf448 types and exceptions must be identical objects (not duplicates).
    assert x448decaf.SecretKey is decaf448.SecretKey
    assert x448decaf.PublicKey is decaf448.PublicKey
    assert x448decaf.Tweak is decaf448.Tweak
    assert x448decaf.Decaf448Error is decaf448.Decaf448Error
    assert x448decaf.InvalidSecretKeyError is decaf448.InvalidSecretKeyError
    assert x448decaf.InvalidPublicKeyError is decaf448.InvalidPublicKeyError
    assert x448decaf.InvalidTweakError is decaf448.InvalidTweakError
    assert x448decaf.zeroize is decaf448.zeroize
    assert x448decaf.ct_eq is decaf448.ct_eq
    assert x448decaf.ct_is_zero is decaf448.ct_is_zero
    assert x448decaf.order_public_keys is decaf448.order_public_keys
    assert x448decaf.Keypair is x448decaf.KeyPair
    assert x448decaf.SECRET_KEY_LEN == 56
    assert x448decaf.PUBLIC_KEY_LEN == 56
    assert x448decaf.TWEAK_LEN == 56
    assert x448decaf.WIDE_SCALAR_LEN == 112

    # Runtime exception hierarchy: X448DecafError inherits from decaf448.Decaf448Error -> ValueError.
    assert issubclass(X448DecafError, Decaf448Error)
    assert issubclass(X448DecafError, ValueError)
    assert X448DecafError.__module__ == "x448decaf"
    assert X448DecafError.__name__ == "X448DecafError"
    assert not issubclass(InvalidSecretKeyError, X448DecafError)
    assert not issubclass(InvalidPublicKeyError, X448DecafError)
    assert not issubclass(X448DecafError, InvalidSecretKeyError)
    assert not issubclass(X448DecafError, InvalidPublicKeyError)

    # Every symbol in __all__ must be exported and no raw DH point API may exist.
    for name in x448decaf.__all__:
        assert hasattr(x448decaf, name)
    for forbidden in ("raw_dh", "shared_point", "scalar_mul", "dh_point"):
        assert not hasattr(x448decaf, forbidden)
        assert not hasattr(KeyPair, forbidden)
        assert not hasattr(SharedKey, forbidden)

    # SharedKey and KeyPair cannot be directly instantiated (KDF-only / validated constructors).
    with pytest.raises(TypeError):
        SharedKey()
    with pytest.raises(TypeError):
        SharedKey(b"\x00" * 32)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        KeyPair()
    with pytest.raises(TypeError):
        KeyPair(b"\x01" + b"\x00" * 55)  # type: ignore[call-arg]


def test_deterministic_reference_vectors_match_zig_c_rust_and_hashlib() -> None:
    sk2 = SecretKey.from_bytes(scalar_from_u8(2))
    sk3 = SecretKey.from_bytes(scalar_from_u8(3))
    sk5 = SecretKey.from_bytes(scalar_from_u8(5))
    pk2 = PublicKey.from_bytes(RFC9496_B2)
    pk3 = PublicKey.from_bytes(RFC9496_B3)
    pk5 = PublicKey.from_bytes(RFC9496_B5)

    assert sk2.public_key() == pk2
    assert sk3.public_key() == pk3
    assert sk5.public_key() == pk5

    # Vector 1: sk_A = 2, sk_B = 3, S = B[6], ctx = b"", out_len = 32.
    expected_v1 = hex_bytes(
        32, "a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9"
    )
    assert expected_v1 == reference_kdf(RFC9496_B6, RFC9496_B2, RFC9496_B3, 32, b"")

    v1_ab = exchange(sk2, pk3)
    v1_ba = exchange(sk3, pk2, b"")
    assert v1_ab == v1_ba
    assert bytes(v1_ab) == expected_v1
    assert v1_ab.to_bytes() == expected_v1
    assert bytes(v1_ab) != RFC9496_B6[:32]
    assert derive_key(sk2, pk3, 32) == expected_v1
    assert derive_key(sk3, pk2, 32, b"") == expected_v1

    # Vector 2: ctx = b"x448decaf-test-context", out_len = 64 vs 32.
    ctx2 = b"x448decaf-test-context"
    expected_v2_64 = hex_bytes(
        64,
        "7efccbebd948ff03f808e6d9c54a4003d11637f560c4167085f7d739722a8657"
        "78c18a849862ccd5b30fae890450449f5f202d4ffb4824343ab5e1f8993fad5e",
    )
    expected_v2_32 = hex_bytes(
        32, "18d4f20d0e9c4a1f801c8280f2d5813052dbdee19df7e0aee79d4bac193754f7"
    )
    assert expected_v2_64 == reference_kdf(RFC9496_B6, RFC9496_B2, RFC9496_B3, 64, ctx2)
    assert expected_v2_32 == reference_kdf(RFC9496_B6, RFC9496_B2, RFC9496_B3, 32, ctx2)

    out64_ab = derive_key(sk2, pk3, 64, ctx2)
    out64_ba = derive_key(sk3, pk2, length=64, context=ctx2)
    assert out64_ab == expected_v2_64
    assert out64_ba == expected_v2_64

    v2_32 = exchange(sk2, pk3, ctx2)
    assert bytes(v2_32) == expected_v2_32
    assert bytes(v2_32) != out64_ab[:32]

    # Vector 3 (Self-DH): sk = 3, peer_pk = B[3], S = B[9], ctx = b"self-dh", out_len = 32.
    expected_v3 = hex_bytes(
        32, "b7a985ecdc4ef8d1225c4a949ce6a64c66654e8af0805565707742e4d68e8a3f"
    )
    assert expected_v3 == reference_kdf(RFC9496_B9, RFC9496_B3, RFC9496_B3, 32, b"self-dh")
    assert bytes(exchange(sk3, pk3, b"self-dh")) == expected_v3

    # Vector 4 (Multi-block absorb & squeeze > 136B SHAKE256 rate):
    # sk_A = 3, sk_B = 5, S = B[15], 200-byte context, out_len = 150.
    ctx4 = bytes((i * 37 + 11) & 0xFF for i in range(200))
    expected_v4 = hex_bytes(
        150,
        "3917542658617210e5454ba3775dbb5e0a1a69564fd739bde046d317dd21448b"
        "bdd714e2718cc35290ed518c67c4ea5f884bafa47415ccebe8caf9fa1b015795"
        "2987d6133c285a9c40be1f8fa07de2ba77313eb90449a1e013ddacf77662aefa"
        "8625a77d67875c1ef151ed263fd565022d95952fd1d2b89c84231b2f8f6d434b"
        "57f8002482b168893bf842e19502dfa415135e472229",
    )
    assert expected_v4 == reference_kdf(RFC9496_B15, RFC9496_B3, RFC9496_B5, 150, ctx4)
    assert derive_key(sk3, pk5, 150, ctx4) == expected_v4
    assert derive_key(sk5, pk3, 150, ctx4) == expected_v4

    # Output-length boundaries: 1, 136 (exact rate), 137 (rate + 1), 512 bytes.
    assert derive_key(sk2, pk3, 1) == b"\x74"

    expected_136 = hex_bytes(
        136,
        "3559f1ed7e6e0c7fcfea0399dee4102cfbabfa19eb4dfb43cec007d44fdbc9dd"
        "cab6d5c8ac8494961b56ba85aafd55af1508fa3d959fbe97f37c089e6047b592"
        "2cd83e9a4bc649d65462d45497c6fc8a7819568852c3c114beb03a9c44a02fe2"
        "326b4ef4d43836eee7c30433a2e642b3b29396009962e08ce6a23e15c4c1f005"
        "ad8cfcd338ecb279",
    )
    expected_137 = hex_bytes(
        137,
        "00c4dc82d039e73996bfdc17629a6d893871243b0f10eaddd5cb8b78f37c765c"
        "653b372607b73093da61aedf72582424496b89cac2152019a0c51e3d748d8647"
        "cdc4a7dc883acae0bd23e95f4a3cdbc01e5743fe557e0c9326cecaefb723c5c4a"
        "f9dcce51a04d957297500564367caeb9b2061da4d9dd82566d5a30a76dd8a2d1"
        "88bd86f408247857c",
    )
    out136 = derive_key(sk2, pk3, 136)
    out137 = derive_key(sk2, pk3, 137)
    assert out136 == expected_136
    assert out137 == expected_137
    assert out136 != out137[:136]

    out512_ab = derive_key(sk2, pk3, 512, ctx2)
    out512_ba = derive_key(sk3, pk2, 512, ctx2)
    assert len(out512_ab) == 512
    assert out512_ab == out512_ba
    assert out512_ab == reference_kdf(RFC9496_B6, RFC9496_B2, RFC9496_B3, 512, ctx2)


def test_decaf448_interop_byteslike_variants_and_commutativity() -> None:
    seed_a = deterministic_seed(43, 19)
    seed_b = deterministic_seed(71, 103)

    kp_a = KeyPair.from_bytes_wide(seed_a)
    kp_b = KeyPair.from_bytes_wide(bytearray(seed_b))
    padded_seed_a = b"\xaa\xbb" + seed_a + b"\xcc"
    assert KeyPair.from_bytes_wide(memoryview(padded_seed_a)[2:-1]) == kp_a

    sk_a = kp_a.secret_key()
    pk_a = kp_a.public_key()
    sk_b = kp_b.secret_key()
    pk_b = kp_b.public_key()

    assert isinstance(sk_a, decaf448.SecretKey)
    assert isinstance(pk_a, decaf448.PublicKey)
    assert sk_a.public_key() == pk_a
    assert sk_b.public_key() == pk_b
    assert pk_a != pk_b

    # KeyPair.from_secret_key accepts decaf448.SecretKey and all BytesLike variants.
    sk_a_bytes = bytes(sk_a)
    padded_sk = bytearray(b"\x11\x22\x33" + sk_a_bytes + b"\x44")
    assert KeyPair.from_secret_key(sk_a) == kp_a
    assert KeyPair.from_secret_key(sk_a_bytes) == kp_a
    assert KeyPair.from_secret_key(bytearray(sk_a_bytes)) == kp_a
    assert KeyPair.from_secret_key(memoryview(padded_sk)[3:-1]) == kp_a

    ctx = b"p2p-session"
    ref = kp_a.exchange(pk_b, ctx)
    assert kp_b.exchange(pk_a, ctx) == ref
    assert exchange(sk_a, pk_b, ctx) == ref
    assert exchange(sk_b, pk_a, ctx) == ref

    # Exercise all BytesLike forms for sk, peer_pk, and context.
    pk_b_bytes = bytes(pk_b)
    padded_pk = b"\xee" + pk_b_bytes + b"\xff"
    padded_ctx = bytearray(b"XX" + ctx + b"YY")

    assert exchange(sk_a_bytes, pk_b_bytes, ctx) == ref
    assert exchange(bytearray(sk_a_bytes), bytearray(pk_b_bytes), bytearray(ctx)) == ref
    assert (
        exchange(
            memoryview(padded_sk)[3:-1],
            memoryview(padded_pk)[1:-1],
            memoryview(padded_ctx)[2:-2],
        )
        == ref
    )
    assert exchange(sk_a, bytearray(pk_b_bytes), memoryview(padded_ctx)[2:-2]) == ref
    assert kp_a.exchange(memoryview(padded_pk)[1:-1], bytearray(ctx)) == ref

    dk_ref = kp_a.derive_key(pk_b, 96, ctx)
    assert len(dk_ref) == 96
    assert kp_b.derive_key(pk_a, 96, ctx) == dk_ref
    assert derive_key(sk_a, pk_b, 96, ctx) == dk_ref
    assert (
        derive_key(
            bytearray(sk_a_bytes),
            memoryview(padded_pk)[1:-1],
            96,
            memoryview(padded_ctx)[2:-2],
        )
        == dk_ref
    )

    # Boundary scalars: (l - 1) and (l - 2).
    kp_lm1 = KeyPair.from_secret_key((GROUP_ORDER_L - 1).to_bytes(56, "little"))
    kp_lm2 = KeyPair.from_secret_key((GROUP_ORDER_L - 2).to_bytes(56, "little"))
    assert kp_lm1.exchange(kp_lm2.public_key(), b"boundary") == kp_lm2.exchange(
        kp_lm1.public_key(), b"boundary"
    )


def test_homomorphic_additive_tweaking_interoperates_with_ecdh() -> None:
    # Anchored vector check: sk = 1 + tweak 1 == 2, peer = B[3] -> Vector 1.
    expected_v1 = hex_bytes(
        32, "a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9"
    )
    sk1 = SecretKey.from_bytes(scalar_from_u8(1))
    pk1 = PublicKey.from_bytes(RFC9496_B1)
    sk3 = SecretKey.from_bytes(scalar_from_u8(3))
    pk3 = PublicKey.from_bytes(RFC9496_B3)
    t_one = Tweak.from_bytes(scalar_from_u8(1))

    assert bytes(exchange(sk1.tweak_add(t_one), pk3)) == expected_v1
    assert bytes(exchange(sk3, pk1.tweak_add(t_one))) == expected_v1

    # Full 446-bit keys: single-sided and double-sided tweaking.
    kp_a = KeyPair.from_bytes_wide(deterministic_seed(31, 17))
    kp_b = KeyPair.from_bytes_wide(deterministic_seed(67, 211))
    t1_bytes = deterministic_scalar_bytes(47, 5, 0x2D)
    t2_bytes = deterministic_scalar_bytes(83, 13, 0x3A)
    t1 = Tweak.from_bytes(t1_bytes)
    t2 = Tweak.from_bytes(t2_bytes)

    kp_a_tw = kp_a.tweak_add(t1)
    kp_b_tw = kp_b.tweak_add(t2)

    assert kp_a_tw.secret_key() == kp_a.secret_key().tweak_add(t1)
    assert kp_a_tw.public_key() == kp_a.public_key().tweak_add(t1)

    # BytesLike tweaks (bytes, bytearray, sliced memoryview) match Tweak object.
    assert kp_a.tweak_add(t1_bytes) == kp_a_tw
    assert kp_a.tweak_add(bytearray(t1_bytes)) == kp_a_tw
    assert kp_a.tweak_add(memoryview(b"\x99" + t1_bytes + b"\x88")[1:-1]) == kp_a_tw

    s_alice = kp_a_tw.exchange(kp_b.public_key(), b"tweaked-ecdh")
    s_bob = exchange(kp_b.secret_key(), kp_a.public_key().tweak_add(t1), b"tweaked-ecdh")
    assert s_alice == s_bob

    # Double-sided tweaking.
    assert kp_a_tw.exchange(kp_b_tw.public_key(), b"both-tweaked") == kp_b_tw.exchange(
        kp_a_tw.public_key(), b"both-tweaked"
    )

    # Zero tweak is identity.
    assert kp_a.tweak_add(Tweak.zero()) == kp_a
    assert kp_a.tweak_add(b"\x00" * 56) == kp_a

    # Wrap-around modulo l: (l - 1) + 2 == 1 -> B[1].
    kp_lm1 = KeyPair.from_secret_key((GROUP_ORDER_L - 1).to_bytes(56, "little"))
    kp_wrapped = kp_lm1.tweak_add(scalar_from_u8(2))
    assert kp_wrapped.secret_key() == sk1
    assert kp_wrapped.public_key() == pk1
    assert kp_wrapped.exchange(pk3, b"wrap") == exchange(sk3, pk1, b"wrap")

    # Tweak cancellation (-sk mod l) raises InvalidSecretKeyError.
    cancel_tweak = Tweak.from_scalar(-kp_a.secret_key().to_scalar())
    with pytest.raises(InvalidSecretKeyError):
        kp_a.tweak_add(cancel_tweak)

    # Non-canonical or wrong-length tweaks raise InvalidTweakError.
    for bad_tweak in (
        GROUP_ORDER_L.to_bytes(56, "little"),
        b"\xff" * 56,
        b"\x00" * 55,
        b"\x00" * 57,
    ):
        with pytest.raises(InvalidTweakError):
            kp_a.tweak_add(bad_tweak)


def test_context_and_output_length_domain_separation() -> None:
    kp_a = KeyPair.from_secret_key(deterministic_scalar_bytes(37, 13, 0x2A))
    kp_b = KeyPair.from_secret_key(deterministic_scalar_bytes(59, 29, 0x31))

    contexts = [b"", b"\x00", b"\x00" * 8, b"ctx-a", b"ctx-b"]
    derived = [kp_a.exchange(kp_b.public_key(), c) for c in contexts]
    for i in range(len(derived)):
        for j in range(i + 1, len(derived)):
            assert derived[i] != derived[j]

    k32 = kp_a.derive_key(kp_b.public_key(), 32, b"len-sep")
    k64 = kp_a.derive_key(kp_b.public_key(), 64, b"len-sep")
    assert k32 == bytes(kp_a.exchange(kp_b.public_key(), b"len-sep"))
    assert k32 != k64[:32]


def test_invalid_keys_and_invalid_output_lengths() -> None:
    valid_sk = SecretKey.from_bytes(scalar_from_u8(2))
    valid_pk = PublicKey.from_bytes(RFC9496_B3)
    valid_kp = KeyPair.from_secret_key(valid_sk)

    # Invalid secret keys -> decaf448.InvalidSecretKeyError (NOT X448DecafError).
    invalid_sks = [
        b"",
        b"\x01" * 55,
        b"\x01" * 57,
        b"\x00" * 56,
        GROUP_ORDER_L.to_bytes(56, "little"),
        (GROUP_ORDER_L + 1).to_bytes(56, "little"),
        (2**446).to_bytes(56, "little"),
        b"\xff" * 56,
    ]
    for bad_sk in invalid_sks:
        with pytest.raises(InvalidSecretKeyError) as exc_sk:
            exchange(bad_sk, valid_pk)
        assert not isinstance(exc_sk.value, X448DecafError)
        with pytest.raises(InvalidSecretKeyError):
            derive_key(bad_sk, valid_pk, 32)
        with pytest.raises(InvalidSecretKeyError):
            KeyPair.from_secret_key(bad_sk)

    # Invalid wide seeds -> decaf448.InvalidSecretKeyError.
    l_seed = GROUP_ORDER_L.to_bytes(56, "little") + b"\x00" * 56
    for bad_seed in (b"", b"\x01" * 56, b"\x01" * 111, b"\x01" * 113, b"\x00" * 112, l_seed):
        with pytest.raises(InvalidSecretKeyError):
            KeyPair.from_bytes_wide(bad_seed)

    # Invalid public keys (identity, p, 0xFF..FF, wrong lengths, all 21 RFC 9496 B.2 vectors)
    # -> decaf448.InvalidPublicKeyError (NOT X448DecafError).
    invalid_pks = [
        b"",
        b"\x01" * 55,
        b"\x01" * 57,
        b"\x00" * 56,
        FIELD_PRIME_P.to_bytes(56, "little"),
        b"\xff" * 56,
        *RFC9496_B2_INVALID,
    ]
    for bad_pk in invalid_pks:
        with pytest.raises(InvalidPublicKeyError) as exc_pk:
            exchange(valid_sk, bad_pk)
        assert not isinstance(exc_pk.value, X448DecafError)
        with pytest.raises(InvalidPublicKeyError):
            derive_key(valid_sk, bad_pk, 32)
        with pytest.raises(InvalidPublicKeyError):
            valid_kp.exchange(bad_pk)
        with pytest.raises(InvalidPublicKeyError):
            valid_kp.derive_key(bad_pk, 32)

    # Invalid output lengths (0, negative) -> X448DecafError (subclass of Decaf448Error & ValueError).
    for bad_len in (0, -1, -10**30):
        with pytest.raises(X448DecafError) as exc_len:
            derive_key(valid_sk, valid_pk, bad_len)
        assert isinstance(exc_len.value, Decaf448Error)
        assert isinstance(exc_len.value, ValueError)
        assert not isinstance(exc_len.value, InvalidSecretKeyError)
        assert not isinstance(exc_len.value, InvalidPublicKeyError)
        with pytest.raises(X448DecafError):
            valid_kp.derive_key(valid_pk, bad_len)

    # Integer overflow / excessive allocation on output length -> OverflowError / MemoryError.
    with pytest.raises(OverflowError):
        derive_key(valid_sk, valid_pk, 2**100)
    with pytest.raises(OverflowError):
        valid_kp.derive_key(valid_pk, 2**100)
    with pytest.raises(MemoryError):
        derive_key(valid_sk, valid_pk, 1 << 60)
    with pytest.raises(MemoryError):
        valid_kp.derive_key(valid_pk, 1 << 60)

    # Released memoryview propagates ValueError (not misclassified as TypeError).
    mv = memoryview(bytearray(bytes(valid_pk)))
    mv.release()
    with pytest.raises(ValueError):
        exchange(valid_sk, mv)
    with pytest.raises(ValueError):
        exchange(valid_sk, valid_pk, mv)


def test_type_confusion_and_swapped_key_classes_raise_type_error() -> None:
    sk = SecretKey.from_bytes(scalar_from_u8(2))
    pk = PublicKey.from_bytes(RFC9496_B3)
    kp = KeyPair.from_secret_key(sk)
    tw = Tweak.from_bytes(scalar_from_u8(1))
    sc = Scalar.one()
    el = Element.generator()
    shared = exchange(sk, pk)

    # Swapped decaf448 key classes must be explicitly rejected with TypeError.
    with pytest.raises(TypeError):
        exchange(pk, pk)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        exchange(sk, sk)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        derive_key(pk, pk, 32)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        derive_key(sk, sk, 32)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        KeyPair.from_secret_key(pk)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        kp.exchange(sk)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        kp.derive_key(sk, 32)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        kp.tweak_add(sk)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        kp.tweak_add(pk)  # type: ignore[arg-type]

    # Other decaf448 / x448decaf / built-in wrong types raise TypeError.
    for wrong in (tw, sc, el, shared, kp, "not-bytes", 123, None):
        with pytest.raises(TypeError):
            exchange(wrong, pk)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            exchange(sk, wrong)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            KeyPair.from_secret_key(wrong)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            KeyPair.from_bytes_wide(wrong)  # type: ignore[arg-type]

    for wrong_ctx in ("str-context", 42, None, pk, sk):
        with pytest.raises(TypeError):
            exchange(sk, pk, wrong_ctx)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            derive_key(sk, pk, 32, wrong_ctx)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            kp.exchange(pk, wrong_ctx)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            kp.derive_key(pk, 32, wrong_ctx)  # type: ignore[arg-type]

    for wrong_len in ("32", 32.0, None):
        with pytest.raises(TypeError):
            derive_key(sk, pk, wrong_len)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            kp.derive_key(pk, wrong_len)  # type: ignore[arg-type]


def test_redaction_equality_hashing_and_zeroization() -> None:
    kp_a = KeyPair.from_secret_key(deterministic_scalar_bytes(41, 17, 0x25))
    kp_b = KeyPair.from_secret_key(deterministic_scalar_bytes(73, 19, 0x1E))

    shared1 = kp_a.exchange(kp_b.public_key(), b"hygiene")
    shared2 = kp_b.exchange(kp_a.public_key(), b"hygiene")
    shared_other = kp_a.exchange(kp_b.public_key(), b"other")

    # SharedKey conversions, redaction, equality, and non-hashability.
    assert len(shared1) == 32
    assert not shared1.is_zero()
    assert shared1 == shared2
    assert not (shared1 != shared2)
    assert shared1 != shared_other
    assert shared1 != bytes(shared1)
    assert shared1 != "not-a-key"
    assert repr(shared1) == "SharedKey([REDACTED])"
    assert str(shared1) == "SharedKey([REDACTED])"
    hex_str = shared1.to_hex()
    assert len(hex_str) == 64
    assert hex_str == hex_str.lower()
    assert bytes.fromhex(hex_str) == shared1.to_bytes()
    assert hex_str not in repr(shared1)
    with pytest.raises(TypeError):
        hash(shared1)

    # SharedKey.zeroize() wipes in place.
    shared1.zeroize()
    assert shared1.is_zero()
    assert bytes(shared1) == b"\x00" * 32
    assert shared1.to_bytes() == b"\x00" * 32
    assert shared1.to_hex() == "00" * 32
    assert shared1 != shared2
    assert repr(shared1) == "SharedKey([REDACTED])"

    # KeyPair redaction, equality, non-hashability, and zeroize().
    assert repr(kp_a) == "KeyPair([REDACTED])"
    assert str(kp_a) == "KeyPair([REDACTED])"
    assert kp_a.secret_key().to_hex() not in repr(kp_a)
    assert kp_a == KeyPair.from_secret_key(kp_a.secret_key())
    assert kp_a != kp_b
    assert kp_a != "not-a-keypair"
    with pytest.raises(TypeError):
        hash(kp_a)

    pk_b = kp_b.public_key()
    tweak = Tweak.from_bytes(scalar_from_u8(1))
    kp_a.zeroize()
    assert repr(kp_a) == "KeyPair([ZEROIZED])"
    assert str(kp_a) == "KeyPair([ZEROIZED])"
    assert kp_a != kp_a
    assert kp_a != kp_b
    with pytest.raises(InvalidSecretKeyError):
        kp_a.secret_key()
    with pytest.raises(InvalidSecretKeyError):
        kp_a.public_key()
    with pytest.raises(InvalidSecretKeyError):
        kp_a.exchange(pk_b)
    with pytest.raises(InvalidSecretKeyError):
        kp_a.derive_key(pk_b, 32)
    with pytest.raises(InvalidSecretKeyError):
        kp_a.tweak_add(tweak)
    # Second zeroize() is a safe idempotent no-op.
    kp_a.zeroize()
    assert repr(kp_a) == "KeyPair([ZEROIZED])"

    # Zeroized decaf448.SecretKey passed to x448decaf raises InvalidSecretKeyError.
    sk_tmp = SecretKey.from_bytes(scalar_from_u8(7))
    sk_tmp.zeroize()
    with pytest.raises(InvalidSecretKeyError):
        exchange(sk_tmp, pk_b)
    with pytest.raises(InvalidSecretKeyError):
        derive_key(sk_tmp, pk_b, 32)
    with pytest.raises(InvalidSecretKeyError):
        KeyPair.from_secret_key(sk_tmp)

    # Interop with decaf448.KeyPair, context managers, and shared decaf448 utilities.
    dkp = decaf448.KeyPair.from_bytes_wide(deterministic_seed(17, 5))
    xkp = KeyPair.from_decaf(dkp)
    assert xkp.to_decaf() == dkp
    assert xkp == KeyPair.from_hex(dkp.secret_key().to_hex())
    assert xkp == KeyPair.from_bytes(dkp.secret_key().to_bytes())
    assert xkp == xkp.clone()
    assert x448decaf.exchange_keypair(dkp, pk_b, b"dkp") == xkp.exchange(pk_b, b"dkp")
    assert x448decaf.derive_keypair(dkp, pk_b, 48, b"dkp") == xkp.derive_key(pk_b, 48, b"dkp")

    with KeyPair.from_decaf(dkp) as scoped_kp:
        with scoped_kp.exchange(pk_b, b"ctx-mgr") as scoped_shared:
            assert not scoped_shared.is_zero()
        assert scoped_shared.is_zero()
    assert repr(scoped_kp) == "KeyPair([ZEROIZED])"

    buf = bytearray(b"\xaa" * 16)
    x448decaf.zeroize(buf)
    assert x448decaf.ct_is_zero(buf)
    assert x448decaf.ct_eq(buf, b"\x00" * 16)
