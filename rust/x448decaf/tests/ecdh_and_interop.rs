use core::any::TypeId;
use core::error::Error as CoreError;
use core::mem::MaybeUninit;
use core::ptr;

use decaf448::{Element, Scalar};
use x448decaf::{
    DOMAIN_TAG, Error, KeyPair, Keypair, PUBLIC_KEY_LEN, PublicKey, SECRET_KEY_LEN, SHARED_KEY_LEN,
    SecretKey, SharedKey, TWEAK_LEN, Tweak, WIDE_SCALAR_LEN, ct_eq, ct_is_zero, derive_key,
    derive_keypair, exchange, exchange_keypair, order_public_keys, zeroize,
};

fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
    let cleaned: String = hex.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    decaf448::hex::decode_hex::<N>(&cleaned, false).unwrap()
}

fn scalar_from_u8(v: u8) -> [u8; 56] {
    let mut out = [0u8; 56];
    out[0] = v;
    out
}

fn deterministic_seed(mul_step: usize, add_bias: usize) -> [u8; 112] {
    let mut seed = [0u8; 112];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = (i * mul_step + add_bias) as u8;
    }
    seed
}

fn deterministic_scalar_bytes(mul_step: usize, add_bias: usize, msb: u8) -> [u8; 56] {
    let mut out = [0u8; 56];
    for (i, byte) in out.iter_mut().enumerate().take(55) {
        *byte = (i * mul_step + add_bias) as u8;
    }
    out[55] = msb;
    out
}

const SCALAR_L_MINUS_2_HEX: &str = concat!(
    "f14458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c",
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f"
);
const SCALAR_L_MINUS_1_HEX: &str = concat!(
    "f24458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c",
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f"
);
const SCALAR_L_HEX: &str = concat!(
    "f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c",
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f"
);
const SCALAR_L_PLUS_1_HEX: &str = concat!(
    "f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c",
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f"
);
const SCALAR_POW446_HEX: &str = concat!(
    "00000000 00000000 00000000 00000000 00000000 00000000 00000000",
    "00000000 00000000 00000000 00000000 00000000 00000000 00000040"
);
const FIELD_P_HEX: &str = concat!(
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"
);

// RFC 9496 Appendix B.1 generator multiples.
const RFC9496_B1_HEX: &str = concat!(
    "66666666 66666666 66666666 66666666 66666666 66666666 66666666",
    "33333333 33333333 33333333 33333333 33333333 33333333 33333333"
);
const RFC9496_B2_HEX: &str = concat!(
    "c898eb4f 87f97c56 4c6fd61f c7e49689 314a1f81 8ec85eeb 3bd5514a",
    "c816d387 78f69ef3 47a89fca 817e66de fdedce17 8c7cc709 b2116e75"
);
const RFC9496_B3_HEX: &str = concat!(
    "a0c09bf2 ba7208fd a0f4bfe3 d0f5b29a 54301230 6d43831b 5adc6fe7",
    "f8596fa3 08763db1 5468323b 11cf6e4a eb8c18fe 44678f44 545a69bc"
);
const RFC9496_B5_HEX: &str = concat!(
    "1c5bbecf 4741dfaa e79db72d face00ea aac502c2 060934b6 eaaeca6a",
    "20bd3da9 e0be8777 f7d02033 d1b15884 232281a4 1fc7f80e ed04af5e"
);
const RFC9496_B6_HEX: &str = concat!(
    "86ff0182 d40f7f9e db786251 5821bd67 bfd6165a 3c44de95 d7df79b8",
    "779ccf64 60e3c68b 70c16aaa 280f2d7b 3f22d745 b97a8990 6cfc476c"
);

// Representative RFC 9496 Appendix B.2 invalid encodings covering all 3 rejection classes.
const RFC9496_B2_INVALID: [&str; 6] = [
    // Non-canonical field encodings (>= p).
    "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    "86fcc721 2bd4a0b9 80928666 dc28c444 a605ef38 e09fb569 e28d4443 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    // Negative field elements (LSB == 1).
    "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
    "455d3802 38434ab7 40a56267 f4f46b7d 2eb2dd8e e905e51d 7b0ae8a6 cb2bae50 1e67df34 ab21fa45 946068c9 f233939b 1d9521a9 98b7cb93",
    // Non-square x^2.
    "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
    "8ca37ee2 b15693f0 6e910cf4 3c4e32f1 d5551dda 8b1e48cb 6ddd55e4 40dbc7b2 96b60191 9a4e4069 f59239ca 247ff693 f7daa42f 086122b1",
];

#[test]
fn shared_decaf448_type_identity_and_dual_archive_linking() {
    assert_eq!(DOMAIN_TAG, "x448decaf-v1");
    assert_eq!(SHARED_KEY_LEN, 32);
    assert_eq!(SharedKey::LEN, 32);

    // Re-exported key types must be identical to `decaf448`'s own types (no duplicate wrappers).
    assert_eq!(
        TypeId::of::<SecretKey>(),
        TypeId::of::<decaf448::SecretKey>()
    );
    assert_eq!(
        TypeId::of::<PublicKey>(),
        TypeId::of::<decaf448::PublicKey>()
    );
    assert_eq!(TypeId::of::<Tweak>(), TypeId::of::<decaf448::Tweak>());
    assert_eq!(TypeId::of::<KeyPair>(), TypeId::of::<Keypair>());
    assert_eq!(SECRET_KEY_LEN, 56);
    assert_eq!(PUBLIC_KEY_LEN, 56);
    assert_eq!(TWEAK_LEN, 56);
    assert_eq!(WIDE_SCALAR_LEN, 112);

    // Exercise symbols from both `libdecaf448.a` (Scalar, Element, SecretKey, PublicKey, Tweak, KeyPair)
    // and `libx448decaf.a` (exchange, derive_key, zeroize) in the same binary.
    let s2 = Scalar::from(2u64);
    let s3 = Scalar::from(3u64);
    let sk2 = decaf448::SecretKey::from_scalar(&s2).unwrap();
    let dkp2 = decaf448::KeyPair::from_secret_key(sk2.clone());
    let pk3 = decaf448::PublicKey::from_element(Element::GENERATOR * &s3).unwrap();
    assert_eq!(pk3.as_bytes(), &decode_hex::<56>(RFC9496_B3_HEX));

    let shared = exchange(&sk2, &pk3, b"").unwrap();
    assert_eq!(shared, exchange_keypair(&dkp2, &pk3, b"").unwrap());
    let wrapped_kp2 = KeyPair::from(dkp2.clone());
    assert_eq!(wrapped_kp2.as_decaf448(), &dkp2);
    assert_eq!(shared, wrapped_kp2.exchange(&pk3, b"").unwrap());
    let unwrapped_dkp2: decaf448::KeyPair = wrapped_kp2.into();
    assert_eq!(unwrapped_dkp2, dkp2);

    let mut dk_buf = [0u8; 32];
    derive_keypair(&dkp2, &pk3, b"", &mut dk_buf).unwrap();
    assert!(ct_eq(&dk_buf, shared.as_bytes()));
    assert!(!ct_is_zero(&dk_buf));
    let (lo, hi) = order_public_keys(dkp2.public_key(), &pk3);
    assert_eq!(lo, pk3);
    assert_eq!(hi, *dkp2.public_key());

    assert_eq!(
        shared.as_bytes(),
        &decode_hex::<32>("a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9")
    );
}

#[test]
fn deterministic_reference_vectors_match_zig_and_c() {
    let sk2 = SecretKey::from_bytes(scalar_from_u8(2)).unwrap();
    let sk3 = SecretKey::from_bytes(scalar_from_u8(3)).unwrap();
    let sk5 = SecretKey::from_bytes(scalar_from_u8(5)).unwrap();
    let pk2 = PublicKey::from_bytes(decode_hex::<56>(RFC9496_B2_HEX)).unwrap();
    let pk3 = PublicKey::from_bytes(decode_hex::<56>(RFC9496_B3_HEX)).unwrap();
    let pk5 = PublicKey::from_bytes(decode_hex::<56>(RFC9496_B5_HEX)).unwrap();
    let b6 = decode_hex::<56>(RFC9496_B6_HEX);

    assert_eq!(sk2.public_key(), pk2);
    assert_eq!(sk3.public_key(), pk3);
    assert_eq!(sk5.public_key(), pk5);

    // Vector 1: sk_A = 2, sk_B = 3, ctx = "", out_len = 32.
    let expected_v1 =
        decode_hex::<32>("a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9");
    let v1_ab = exchange(&sk2, &pk3, b"").unwrap();
    let v1_ba = exchange(&sk3, &pk2, b"").unwrap();
    assert_eq!(v1_ab, v1_ba);
    assert_eq!(v1_ab.as_bytes(), &expected_v1);
    assert_ne!(v1_ab.as_bytes(), &b6[..32]);

    let mut dk32 = [0u8; 32];
    derive_key(&sk2, &pk3, b"", &mut dk32).unwrap();
    assert_eq!(dk32, expected_v1);

    // Vector 2: ctx = "x448decaf-test-context", out_len = 64 vs 32 (non-prefix independence).
    let ctx2 = b"x448decaf-test-context";
    let expected_v2_64 = decode_hex::<64>(concat!(
        "7efccbebd948ff03f808e6d9c54a4003d11637f560c4167085f7d739722a8657",
        "78c18a849862ccd5b30fae890450449f5f202d4ffb4824343ab5e1f8993fad5e"
    ));
    let expected_v2_32 =
        decode_hex::<32>("18d4f20d0e9c4a1f801c8280f2d5813052dbdee19df7e0aee79d4bac193754f7");

    let mut out64_ab = [0u8; 64];
    let mut out64_ba = [0u8; 64];
    derive_key(&sk2, &pk3, ctx2, &mut out64_ab).unwrap();
    derive_key(&sk3, &pk2, ctx2, &mut out64_ba).unwrap();
    assert_eq!(out64_ab, expected_v2_64);
    assert_eq!(out64_ba, expected_v2_64);

    let v2_32 = exchange(&sk2, &pk3, ctx2).unwrap();
    assert_eq!(v2_32.as_bytes(), &expected_v2_32);
    assert_ne!(v2_32.as_bytes(), &out64_ab[..32]);

    // Vector 3 (Self-DH): sk = 3, peer_pk = B[3], ctx = "self-dh", out_len = 32.
    let expected_v3 =
        decode_hex::<32>("b7a985ecdc4ef8d1225c4a949ce6a64c66654e8af0805565707742e4d68e8a3f");
    let v3 = exchange(&sk3, &pk3, b"self-dh").unwrap();
    assert_eq!(v3.as_bytes(), &expected_v3);

    // Vector 4 (Multi-block absorb & squeeze > 136B SHAKE256 rate):
    // sk_A = 3, sk_B = 5, 200-byte context, out_len = 150.
    let mut ctx4 = [0u8; 200];
    for (i, byte) in ctx4.iter_mut().enumerate() {
        *byte = (i * 37 + 11) as u8;
    }
    let expected_v4 = decode_hex::<150>(concat!(
        "3917542658617210e5454ba3775dbb5e0a1a69564fd739bde046d317dd21448b",
        "bdd714e2718cc35290ed518c67c4ea5f884bafa47415ccebe8caf9fa1b015795",
        "2987d6133c285a9c40be1f8fa07de2ba77313eb90449a1e013ddacf77662aefa",
        "8625a77d67875c1ef151ed263fd565022d95952fd1d2b89c84231b2f8f6d434b",
        "57f8002482b168893bf842e19502dfa415135e472229"
    ));
    let mut out150_ab = [0u8; 150];
    let mut out150_ba = [0u8; 150];
    derive_key(&sk3, &pk5, &ctx4, &mut out150_ab).unwrap();
    derive_key(&sk5, &pk3, &ctx4, &mut out150_ba).unwrap();
    assert_eq!(out150_ab, expected_v4);
    assert_eq!(out150_ba, expected_v4);

    // Output-length boundary vectors: 1, 136 (exact rate), 137 (rate + 1), 512 bytes.
    let mut out1 = [0u8; 1];
    derive_key(&sk2, &pk3, b"", &mut out1).unwrap();
    assert_eq!(out1[0], 0x74);

    let expected_136 = decode_hex::<136>(concat!(
        "3559f1ed7e6e0c7fcfea0399dee4102cfbabfa19eb4dfb43cec007d44fdbc9dd",
        "cab6d5c8ac8494961b56ba85aafd55af1508fa3d959fbe97f37c089e6047b592",
        "2cd83e9a4bc649d65462d45497c6fc8a7819568852c3c114beb03a9c44a02fe2",
        "326b4ef4d43836eee7c30433a2e642b3b29396009962e08ce6a23e15c4c1f005",
        "ad8cfcd338ecb279"
    ));
    let expected_137 = decode_hex::<137>(concat!(
        "00c4dc82d039e73996bfdc17629a6d893871243b0f10eaddd5cb8b78f37c765c",
        "653b372607b73093da61aedf72582424496b89cac2152019a0c51e3d748d8647",
        "cdc4a7dc883acae0bd23e95f4a3cdbc01e5743fe557e0c9326cecaefb723c5c4a",
        "f9dcce51a04d957297500564367caeb9b2061da4d9dd82566d5a30a76dd8a2d1",
        "88bd86f408247857c"
    ));
    let mut out136 = [0u8; 136];
    let mut out137 = [0u8; 137];
    derive_key(&sk2, &pk3, b"", &mut out136).unwrap();
    derive_key(&sk2, &pk3, b"", &mut out137).unwrap();
    assert_eq!(out136, expected_136);
    assert_eq!(out137, expected_137);
    assert_ne!(&out136[..], &out137[..136]);

    let mut out512_ab = [0u8; 512];
    let mut out512_ba = [0u8; 512];
    derive_key(&sk2, &pk3, ctx2, &mut out512_ab).unwrap();
    derive_key(&sk3, &pk2, ctx2, &mut out512_ba).unwrap();
    assert_eq!(out512_ab, out512_ba);
    zeroize(&mut out512_ab);
    zeroize(&mut out512_ba);
    assert_eq!(out512_ab, [0u8; 512]);
    assert_eq!(out512_ba, [0u8; 512]);
}

#[test]
fn commutativity_keypair_equivalence_and_boundary_scalars() {
    let seed_a = deterministic_seed(43, 19);
    let seed_b = deterministic_seed(71, 103);

    let kp_a = KeyPair::from_bytes_wide(&seed_a).unwrap();
    let kp_b = KeyPair::from_slice_wide(&seed_b).unwrap();
    assert_ne!(kp_a.public_key(), kp_b.public_key());
    assert_eq!(
        kp_a,
        KeyPair::from_secret_key_bytes(kp_a.secret_key().to_bytes()).unwrap()
    );
    assert_eq!(
        kp_a,
        KeyPair::from_secret_key_slice(kp_a.secret_key().as_bytes()).unwrap()
    );
    assert_eq!(kp_a, KeyPair::from(kp_a.secret_key().clone()));
    assert_ne!(kp_a, kp_b);

    let stateless_ab = exchange(kp_a.secret_key(), kp_b.public_key(), b"p2p-session").unwrap();
    let stateless_ba = exchange(kp_b.secret_key(), kp_a.public_key(), b"p2p-session").unwrap();
    let method_ab = kp_a.exchange(kp_b.public_key(), b"p2p-session").unwrap();
    let method_ba = kp_b.exchange(kp_a.public_key(), b"p2p-session").unwrap();
    assert_eq!(stateless_ab, stateless_ba);
    assert_eq!(stateless_ab, method_ab);
    assert_eq!(stateless_ab, method_ba);

    let mut out96_a = [0u8; 96];
    let mut out96_b = [0u8; 96];
    kp_a.derive_key(kp_b.public_key(), b"bulk-96", &mut out96_a)
        .unwrap();
    derive_key(
        kp_b.secret_key(),
        kp_a.public_key(),
        b"bulk-96",
        &mut out96_b,
    )
    .unwrap();
    assert_eq!(out96_a, out96_b);

    // `into_parts` preserves exact keys without copying SecretKey.
    let expected_pk = *kp_a.public_key();
    let (sk_part, pk_part) = kp_a.clone().into_parts();
    assert_eq!(sk_part, *kp_a.secret_key());
    assert_eq!(pk_part, expected_pk);

    // Boundary scalars: (l - 1) and (l - 2).
    let kp_lm1 = KeyPair::from_secret_key_bytes(decode_hex::<56>(SCALAR_L_MINUS_1_HEX)).unwrap();
    let kp_lm2 = KeyPair::from_secret_key_bytes(decode_hex::<56>(SCALAR_L_MINUS_2_HEX)).unwrap();
    assert_eq!(
        kp_lm1.exchange(kp_lm2.public_key(), b"boundary").unwrap(),
        kp_lm2.exchange(kp_lm1.public_key(), b"boundary").unwrap(),
    );
}

#[test]
fn homomorphic_additive_tweaking_interoperates_with_ecdh() {
    // 1. Anchored RFC 9496 vector check: sk = 1 + tweak 1 == 2, peer = B[3] -> Vector 1.
    let expected_v1 =
        decode_hex::<32>("a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9");
    let sk1 = SecretKey::from_bytes(scalar_from_u8(1)).unwrap();
    let pk1 = PublicKey::from_bytes(decode_hex::<56>(RFC9496_B1_HEX)).unwrap();
    let pk3 = PublicKey::from_bytes(decode_hex::<56>(RFC9496_B3_HEX)).unwrap();
    let sk3 = SecretKey::from_bytes(scalar_from_u8(3)).unwrap();
    let t_one = Tweak::from_bytes(scalar_from_u8(1)).unwrap();

    let sk1_tw = sk1.tweak_add(&t_one).unwrap();
    let pk1_tw = pk1.tweak_add(&t_one).unwrap();
    assert_eq!(
        exchange(&sk1_tw, &pk3, b"").unwrap().as_bytes(),
        &expected_v1
    );
    assert_eq!(
        exchange(&sk3, &pk1_tw, b"").unwrap().as_bytes(),
        &expected_v1
    );

    // 2. Full 446-bit keys with single-sided and double-sided tweaking.
    let kp_a = KeyPair::from_bytes_wide(&deterministic_seed(31, 17)).unwrap();
    let kp_b = KeyPair::from_bytes_wide(&deterministic_seed(67, 211)).unwrap();
    let t1 = Tweak::from_bytes(deterministic_scalar_bytes(47, 5, 0x2d)).unwrap();
    let t2 = Tweak::from_bytes(deterministic_scalar_bytes(83, 13, 0x3a)).unwrap();

    let tweaked_sk_a = kp_a.secret_key().tweak_add(&t1).unwrap();
    let tweaked_pk_a = kp_a.public_key().tweak_add(&t1).unwrap();
    let kp_a_tw = kp_a.tweak_add(&t1).unwrap();
    let kp_b_tw = kp_b.tweak_add(&t2).unwrap();

    assert_eq!(kp_a_tw.secret_key(), &tweaked_sk_a);
    assert_eq!(kp_a_tw.public_key(), &tweaked_pk_a);

    let s_alice = exchange(&tweaked_sk_a, kp_b.public_key(), b"tweaked-ecdh").unwrap();
    let s_bob = exchange(kp_b.secret_key(), &tweaked_pk_a, b"tweaked-ecdh").unwrap();
    assert_eq!(s_alice, s_bob);
    assert_eq!(
        s_alice,
        kp_a_tw
            .exchange(kp_b.public_key(), b"tweaked-ecdh")
            .unwrap()
    );

    // Double-sided tweaking: (sk_A + t1) with (pk_B + t2*G) == (sk_B + t2) with (pk_A + t1*G).
    assert_eq!(
        kp_a_tw
            .exchange(kp_b_tw.public_key(), b"both-tweaked")
            .unwrap(),
        kp_b_tw
            .exchange(kp_a_tw.public_key(), b"both-tweaked")
            .unwrap(),
    );

    // Zero tweak is identity.
    assert_eq!(kp_a.tweak_add(&Tweak::ZERO).unwrap(), kp_a);

    // Wrap-around modulo l: (l - 1) + 2 == 1 -> public key B[1].
    let kp_lm1 = KeyPair::from_secret_key_bytes(decode_hex::<56>(SCALAR_L_MINUS_1_HEX)).unwrap();
    let t_two = Tweak::from_bytes(scalar_from_u8(2)).unwrap();
    let kp_wrapped = kp_lm1.tweak_add(&t_two).unwrap();
    assert_eq!(kp_wrapped.secret_key(), &sk1);
    assert_eq!(kp_wrapped.public_key(), &pk1);
    assert_eq!(
        kp_wrapped.exchange(&pk3, b"wrap").unwrap(),
        exchange(&sk3, &pk1, b"wrap").unwrap(),
    );

    // Tweak cancellation (t == -sk mod l) fails cleanly with wrapped decaf448 error.
    let cancel_tweak = Tweak::from(-kp_a.secret_key().to_scalar());
    assert_eq!(
        kp_a.tweak_add(&cancel_tweak),
        Err(Error::Decaf448(decaf448::Error::InvalidSecretKey))
    );
}

#[test]
fn context_separation_length_separation_and_error_handling() {
    let kp_a = KeyPair::from_secret_key_bytes(deterministic_scalar_bytes(37, 13, 0x2a)).unwrap();
    let kp_b = KeyPair::from_secret_key_bytes(deterministic_scalar_bytes(59, 29, 0x31)).unwrap();

    // Distinct contexts (including "", "\x00", 8 zero bytes, "ctx-a", "ctx-b") produce distinct keys.
    let keys = [
        kp_a.exchange(kp_b.public_key(), b"").unwrap(),
        kp_a.exchange(kp_b.public_key(), b"\x00").unwrap(),
        kp_a.exchange(kp_b.public_key(), &[0u8; 8]).unwrap(),
        kp_a.exchange(kp_b.public_key(), b"ctx-a").unwrap(),
        kp_a.exchange(kp_b.public_key(), b"ctx-b").unwrap(),
    ];
    for i in 0..keys.len() {
        for j in (i + 1)..keys.len() {
            assert_ne!(keys[i], keys[j]);
        }
    }

    // Zero output length fails with InvalidOutputLength.
    assert_eq!(
        derive_key(kp_a.secret_key(), kp_b.public_key(), b"ctx", &mut []),
        Err(Error::InvalidOutputLength)
    );
    assert_eq!(
        kp_a.derive_key(kp_b.public_key(), b"ctx", &mut []),
        Err(Error::InvalidOutputLength)
    );

    // Invalid secret keys rejected by KeyPair constructors.
    for bad_sk in [
        [0u8; 56],
        decode_hex::<56>(SCALAR_L_HEX),
        decode_hex::<56>(SCALAR_L_PLUS_1_HEX),
        decode_hex::<56>(SCALAR_POW446_HEX),
        [0xFFu8; 56],
    ] {
        assert_eq!(
            KeyPair::from_secret_key_bytes(bad_sk),
            Err(Error::Decaf448(decaf448::Error::InvalidSecretKey))
        );
        assert_eq!(
            KeyPair::from_secret_key_slice(&bad_sk),
            Err(Error::Decaf448(decaf448::Error::InvalidSecretKey))
        );
    }

    // Wrong slice lengths rejected with InvalidLength.
    assert_eq!(
        KeyPair::from_secret_key_slice(&[1u8; 55]),
        Err(Error::Decaf448(decaf448::Error::InvalidLength {
            expected: 56,
            actual: 55
        }))
    );
    assert_eq!(
        KeyPair::from_slice_wide(&[1u8; 64]),
        Err(Error::Decaf448(decaf448::Error::InvalidLength {
            expected: 112,
            actual: 64
        }))
    );

    // Wide seeds reducing to 0 mod l rejected.
    assert_eq!(
        KeyPair::from_bytes_wide(&[0u8; 112]),
        Err(Error::Decaf448(decaf448::Error::InvalidSecretKey))
    );
    let mut l_seed = [0u8; 112];
    l_seed[..56].copy_from_slice(&decode_hex::<56>(SCALAR_L_HEX));
    assert_eq!(
        KeyPair::from_bytes_wide(&l_seed),
        Err(Error::Decaf448(decaf448::Error::InvalidSecretKey))
    );

    // Invalid public keys (identity, p, 0xFF..FF, RFC 9496 B.2 encodings) rejected.
    for bad_pk in [[0u8; 56], decode_hex::<56>(FIELD_P_HEX), [0xFFu8; 56]] {
        assert_eq!(
            PublicKey::from_bytes(bad_pk),
            Err(decaf448::Error::InvalidPublicKey)
        );
    }
    for bad_hex in RFC9496_B2_INVALID {
        assert_eq!(
            PublicKey::from_bytes(decode_hex::<56>(bad_hex)),
            Err(decaf448::Error::InvalidPublicKey)
        );
    }

    // Error Display and core::error::Error::source() coverage.
    for err in [
        Error::InvalidSecretKey,
        Error::InvalidPublicKey,
        Error::InvalidOutputLength,
        Error::IdentitySharedSecret,
    ] {
        assert!(!format!("{err}").is_empty());
        assert!(err.source().is_none());
    }
    let wrapped = Error::from(decaf448::Error::InvalidTweak);
    assert_eq!(wrapped, Error::Decaf448(decaf448::Error::InvalidTweak));
    assert_eq!(
        format!("{wrapped}"),
        format!("{}", decaf448::Error::InvalidTweak)
    );
    assert!(wrapped.source().is_some());
}

#[test]
fn redaction_hex_zeroize_and_drop_wiping() {
    let kp_a = KeyPair::from_secret_key_bytes(deterministic_scalar_bytes(41, 17, 0x25)).unwrap();
    let kp_b = KeyPair::from_secret_key_bytes(deterministic_scalar_bytes(73, 19, 0x1e)).unwrap();

    let mut shared = kp_a.exchange(kp_b.public_key(), b"hygiene").unwrap();
    assert!(!shared.is_zero());

    // Redacted Debug never leaks secret bytes.
    assert_eq!(format!("{shared:?}"), "SharedKey([REDACTED])");
    let kp_debug = format!("{kp_a:?}");
    assert!(kp_debug.contains("SecretKey([REDACTED])"));
    assert!(!kp_debug.contains(&format!("{:x}", kp_a.secret_key())));

    // Explicit hex formatting and AsRef traits.
    let lower_hex = format!("{shared:x}");
    let upper_hex = format!("{shared:X}");
    assert_eq!(lower_hex.len(), 64);
    assert_eq!(lower_hex.to_ascii_uppercase(), upper_hex);
    assert_eq!(decode_hex::<32>(&lower_hex), shared.to_bytes());
    let as_slice: &[u8] = shared.as_ref();
    let as_arr: &[u8; 32] = shared.as_ref();
    assert_eq!(as_slice, shared.as_bytes());
    assert_eq!(as_arr, shared.as_bytes());

    // SharedKey::zeroize wipes in place.
    let shared_clone = shared.clone();
    assert_eq!(shared, shared_clone);
    shared.zeroize();
    assert!(shared.is_zero());
    assert_eq!(shared.as_bytes(), &[0u8; 32]);
    assert_ne!(shared, shared_clone);

    // Drop zeroization on SharedKey verified via MaybeUninit + drop_in_place + read_volatile.
    {
        let mut slot = MaybeUninit::new(shared_clone);
        unsafe {
            assert!(!slot.assume_init_ref().is_zero());
            ptr::drop_in_place(slot.as_mut_ptr());
            let base = slot.as_ptr().cast::<u8>();
            for i in 0..core::mem::size_of::<SharedKey>() {
                assert_eq!(ptr::read_volatile(base.add(i)), 0u8);
            }
        }
    }

    // Drop zeroization on KeyPair wipes all 56 bytes of its inner SecretKey.
    {
        let mut slot = MaybeUninit::new(kp_a.clone());
        unsafe {
            let base = slot.as_ptr().cast::<u8>();
            let sk_ptr = slot.assume_init_ref().secret_key().as_bytes().as_ptr();
            let sk_offset = sk_ptr.offset_from(base) as usize;
            assert!(sk_offset + SecretKey::LEN <= core::mem::size_of::<KeyPair>());

            ptr::drop_in_place(slot.as_mut_ptr());

            let base_after = slot.as_ptr().cast::<u8>();
            for i in 0..SecretKey::LEN {
                assert_eq!(ptr::read_volatile(base_after.add(sk_offset + i)), 0u8);
            }
        }
    }

    // Consuming KeyPair::zeroize and free-standing x448decaf::zeroize.
    kp_a.zeroize();
    kp_b.zeroize();
    let mut buf = [0xCCu8; 40];
    zeroize(&mut buf[4..36]);
    assert_eq!(&buf[..4], &[0xCCu8; 4]);
    assert_eq!(&buf[4..36], &[0u8; 32]);
    assert_eq!(&buf[36..], &[0xCCu8; 4]);
    zeroize(&mut []);
}
