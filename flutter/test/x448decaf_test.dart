import 'dart:convert';
import 'dart:typed_data';

import 'package:decaf448/decaf448.dart' as decaf;
import 'package:test/test.dart';
import 'package:x448decaf/x448decaf.dart';

const String _scalarLMinus2Hex =
    'f14458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c'
    'ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f';
const String _scalarLMinus1Hex =
    'f24458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c'
    'ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f';
const String _scalarLHex =
    'f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c'
    'ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f';
const String _scalarLPlus1Hex =
    'f44458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c'
    'ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f';
const String _scalarPow446Hex =
    '00000000000000000000000000000000000000000000000000000000'
    '00000000000000000000000000000000000000000000000000000040';
const String _fieldPHex =
    'ffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
    'feffffffffffffffffffffffffffffffffffffffffffffffffffffff';

const String _rfc9496B1Hex =
    '66666666666666666666666666666666666666666666666666666666'
    '33333333333333333333333333333333333333333333333333333333';
const String _rfc9496B2Hex =
    'c898eb4f87f97c564c6fd61fc7e49689314a1f818ec85eeb3bd5514a'
    'c816d38778f69ef347a89fca817e66defdedce178c7cc709b2116e75';
const String _rfc9496B3Hex =
    'a0c09bf2ba7208fda0f4bfe3d0f5b29a543012306d43831b5adc6fe7'
    'f8596fa308763db15468323b11cf6e4aeb8c18fe44678f44545a69bc';
const String _rfc9496B5Hex =
    '1c5bbecf4741dfaae79db72dface00eaaac502c2060934b6eaaeca6a'
    '20bd3da9e0be8777f7d02033d1b15884232281a41fc7f80eed04af5e';

const List<String> _rfc9496B2InvalidHex = <String>[
  '8e24f838059ee9fef1e209126defe53dcd74ef9b6304601c6966099effffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  '86fcc7212bd4a0b980928666dc28c444a605ef38e09fb569e28d4443ffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  '15141bd2121837ef71a0016bd11be757507221c26542244f23806f3fd3496b7d4c36826276f3bf5deea2c60c4fa4cec69946876da497e795',
  '455d380238434ab740a56267f4f46b7d2eb2dd8ee905e51d7b0ae8a6cb2bae501e67df34ab21fa45946068c9f233939b1d9521a998b7cb93',
  '58ad48715c9a102569b68b88362a4b0645781f5a19eb7e59c6a4686fd0f0750ff42e3d7af1ab38c29d69b670f31258919c9fdbf6093d06c0',
  '8ca37ee2b15693f06e910cf43c4e32f1d5551dda8b1e48cb6ddd55e440dbc7b296b601919a4e4069f59239ca247ff693f7daa42f086122b1',
];

Uint8List _scalarFromU8(int v) {
  final out = Uint8List(56);
  out[0] = v;
  return out;
}

Uint8List _deterministicSeed(int mulStep, int addBias) {
  final out = Uint8List(112);
  for (var i = 0; i < 112; i++) {
    out[i] = (i * mulStep + addBias) & 0xff;
  }
  return out;
}

Uint8List _deterministicScalarBytes(int mulStep, int addBias, int msb) {
  final out = Uint8List(56);
  for (var i = 0; i < 55; i++) {
    out[i] = (i * mulStep + addBias) & 0xff;
  }
  out[55] = msb;
  return out;
}

void main() {
  test('shared decaf448 types and dual-library interop', () {
    expect(SecretKey, same(decaf.SecretKey));
    expect(PublicKey, same(decaf.PublicKey));
    expect(Tweak, same(decaf.Tweak));
    expect(Scalar, same(decaf.Scalar));
    expect(Element, same(decaf.Element));
    expect(Keypair, same(KeyPair));

    final s2 = Scalar.fromInt(2);
    final s3 = Scalar.fromInt(3);
    final sk2 = SecretKey.fromScalar(s2);
    final dkp2 = sk2.keyPair();
    final pk3 = PublicKey.fromElement(Element.generator() * s3);

    try {
      expect(pk3.toHex(), equals(_rfc9496B3Hex));

      final shared = exchange(sk2, pk3);
      final sharedDkp = exchangeKeyPair(dkp2, pk3);
      final wrappedKp = KeyPair.fromDecaf(dkp2);
      final unwrappedKp = wrappedKp.toDecaf();
      final sharedWrapped = wrappedKp.exchange(pk3);

      try {
        expect(shared, equals(sharedDkp));
        expect(shared, equals(sharedWrapped));
        expect(unwrappedKp, equals(dkp2));

        final dkBuf = Uint8List(32);
        deriveKeyPairInto(dkp2, pk3, dkBuf);
        expect(dkBuf, equals(shared.toBytes()));

        final (lo, hi) = orderPublicKeys(dkp2.publicKey(), pk3);
        expect(lo, equals(pk3));
        expect(hi, equals(dkp2.publicKey()));
      } finally {
        shared.dispose();
        sharedDkp.dispose();
        wrappedKp.dispose();
        unwrappedKp.dispose();
        sharedWrapped.dispose();
      }
    } finally {
      s2.dispose();
      s3.dispose();
      sk2.dispose();
      dkp2.dispose();
    }
  });

  test('deterministic reference vectors match Zig, C, Rust, Python, and Go', () {
    final sk2 = SecretKey.fromBytes(_scalarFromU8(2));
    final sk3 = SecretKey.fromBytes(_scalarFromU8(3));
    final sk5 = SecretKey.fromBytes(_scalarFromU8(5));

    try {
      final pk2 = PublicKey.fromHex(_rfc9496B2Hex);
      final pk3 = PublicKey.fromHex(_rfc9496B3Hex);
      final pk5 = PublicKey.fromHex(_rfc9496B5Hex);

      expect(sk2.publicKey(), equals(pk2));
      expect(sk3.publicKey(), equals(pk3));
      expect(sk5.publicKey(), equals(pk5));

      // Vector 1: sk_A = 2, sk_B = 3, ctx = "", out_len = 32.
      final expectedV1 = decodeHex(
        'a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9',
        expectedByteLen: 32,
      );
      final v1AB = exchange(sk2, pk3);
      final v1BA = exchange(sk3, pk2, context: Uint8List(0));
      try {
        expect(v1AB, equals(v1BA));
        expect(v1AB.toBytes(), equals(expectedV1));
        expect(deriveKey(sk2, pk3, 32), equals(expectedV1));
      } finally {
        v1AB.dispose();
        v1BA.dispose();
      }

      // Vector 2: ctx = "x448decaf-test-context", out_len = 64 vs 32.
      final ctx2 = Uint8List.fromList(utf8.encode('x448decaf-test-context'));
      final expectedV2_64 = decodeHex(
        '7efccbebd948ff03f808e6d9c54a4003d11637f560c4167085f7d739722a8657'
        '78c18a849862ccd5b30fae890450449f5f202d4ffb4824343ab5e1f8993fad5e',
        expectedByteLen: 64,
      );
      final expectedV2_32 = decodeHex(
        '18d4f20d0e9c4a1f801c8280f2d5813052dbdee19df7e0aee79d4bac193754f7',
        expectedByteLen: 32,
      );

      final out64AB = deriveKey(sk2, pk3, 64, context: ctx2);
      final out64BA = deriveKey(sk3, pk2, 64, context: ctx2);
      expect(out64AB, equals(expectedV2_64));
      expect(out64BA, equals(expectedV2_64));

      final v2_32 = exchange(sk2, pk3, context: ctx2);
      try {
        expect(v2_32.toBytes(), equals(expectedV2_32));
        expect(v2_32.toBytes(), isNot(equals(out64AB.sublist(0, 32))));
      } finally {
        v2_32.dispose();
      }

      // Vector 3 (Self-DH): sk = 3, peer_pk = B[3], ctx = "self-dh", out_len = 32.
      final expectedV3 = decodeHex(
        'b7a985ecdc4ef8d1225c4a949ce6a64c66654e8af0805565707742e4d68e8a3f',
        expectedByteLen: 32,
      );
      final v3 = exchange(
        sk3,
        pk3,
        context: Uint8List.fromList(utf8.encode('self-dh')),
      );
      try {
        expect(v3.toBytes(), equals(expectedV3));
      } finally {
        v3.dispose();
      }

      // Vector 4: Multi-block absorb & squeeze > 136B SHAKE256 rate.
      final ctx4 = Uint8List(200);
      for (var i = 0; i < 200; i++) {
        ctx4[i] = (i * 37 + 11) & 0xff;
      }
      final expectedV4 = decodeHex(
        '3917542658617210e5454ba3775dbb5e0a1a69564fd739bde046d317dd21448b'
        'bdd714e2718cc35290ed518c67c4ea5f884bafa47415ccebe8caf9fa1b015795'
        '2987d6133c285a9c40be1f8fa07de2ba77313eb90449a1e013ddacf77662aefa'
        '8625a77d67875c1ef151ed263fd565022d95952fd1d2b89c84231b2f8f6d434b'
        '57f8002482b168893bf842e19502dfa415135e472229',
        expectedByteLen: 150,
      );
      expect(deriveKey(sk3, pk5, 150, context: ctx4), equals(expectedV4));
      expect(deriveKey(sk5, pk3, 150, context: ctx4), equals(expectedV4));

      // Output length boundaries: 1, 136, 137, 512 bytes.
      expect(deriveKey(sk2, pk3, 1), equals(Uint8List.fromList(const [0x74])));

      final expected136 = decodeHex(
        '3559f1ed7e6e0c7fcfea0399dee4102cfbabfa19eb4dfb43cec007d44fdbc9dd'
        'cab6d5c8ac8494961b56ba85aafd55af1508fa3d959fbe97f37c089e6047b592'
        '2cd83e9a4bc649d65462d45497c6fc8a7819568852c3c114beb03a9c44a02fe2'
        '326b4ef4d43836eee7c30433a2e642b3b29396009962e08ce6a23e15c4c1f005'
        'ad8cfcd338ecb279',
        expectedByteLen: 136,
      );
      final expected137 = decodeHex(
        '00c4dc82d039e73996bfdc17629a6d893871243b0f10eaddd5cb8b78f37c765c'
        '653b372607b73093da61aedf72582424496b89cac2152019a0c51e3d748d8647'
        'cdc4a7dc883acae0bd23e95f4a3cdbc01e5743fe557e0c9326cecaefb723c5c4a'
        'f9dcce51a04d957297500564367caeb9b2061da4d9dd82566d5a30a76dd8a2d1'
        '88bd86f408247857c',
        expectedByteLen: 137,
      );
      final out136 = deriveKey(sk2, pk3, 136);
      final out137 = deriveKey(sk2, pk3, 137);
      expect(out136, equals(expected136));
      expect(out137, equals(expected137));
      expect(out136, isNot(equals(out137.sublist(0, 136))));

      final out512AB = deriveKey(sk2, pk3, 512, context: ctx2);
      final out512BA = deriveKey(sk3, pk2, 512, context: ctx2);
      expect(out512AB, equals(out512BA));
      zeroize(out512AB);
      expect(ctIsZero(out512AB), isTrue);
    } finally {
      sk2.dispose();
      sk3.dispose();
      sk5.dispose();
    }
  });

  test('homomorphic additive tweaking, errors, redaction, and zeroization', () {
    final expectedV1 = decodeHex(
      'a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9',
      expectedByteLen: 32,
    );

    final sk1 = SecretKey.fromBytes(_scalarFromU8(1));
    final pk1 = PublicKey.fromHex(_rfc9496B1Hex);
    final sk3 = SecretKey.fromBytes(_scalarFromU8(3));
    final pk3 = PublicKey.fromHex(_rfc9496B3Hex);
    final tOne = Tweak.fromBytes(_scalarFromU8(1));

    final kpA = KeyPair.fromBytesWide(_deterministicSeed(31, 17));
    final kpB = KeyPair.fromWideBytes(_deterministicSeed(67, 211));
    final t1 = Tweak.fromBytes(_deterministicScalarBytes(47, 5, 0x2d));
    final t2 = Tweak.fromBytes(_deterministicScalarBytes(83, 13, 0x3a));

    try {
      final sk1Tw = sk1.tweakAdd(tOne);
      final pk1Tw = pk1.tweakAdd(tOne);
      final twExA = exchange(sk1Tw, pk3);
      final twExB = exchange(sk3, pk1Tw);
      try {
        expect(twExA.toBytes(), equals(expectedV1));
        expect(twExB.toBytes(), equals(expectedV1));
      } finally {
        sk1Tw.dispose();
        twExA.dispose();
        twExB.dispose();
      }

      final kpATw = kpA.tweakAdd(t1);
      final kpBTw = kpB.tweakAdd(t2);
      final pkATw = kpA.publicKey().tweakAdd(t1);
      final twCtx = Uint8List.fromList(utf8.encode('tweaked-ecdh'));
      final sAlice = kpATw.exchange(kpB.publicKey(), context: twCtx);
      final sBob = kpB.exchange(pkATw, context: twCtx);
      final bothCtx = Uint8List.fromList(utf8.encode('both-tweaked'));
      final bothAB = kpATw.exchange(kpBTw.publicKey(), context: bothCtx);
      final bothBA = kpBTw.exchange(kpATw.publicKey(), context: bothCtx);

      try {
        expect(sAlice, equals(sBob));
        expect(bothAB, equals(bothBA));

        // Zero tweak & wrap-around (l - 1) + 2 == 1 -> B[1].
        final zeroTw = Tweak.zero();
        final kpSame = kpA.tweakAdd(zeroTw);
        final kpLm1 = KeyPair.fromHex(_scalarLMinus1Hex);
        final kpLm2 = KeyPair.fromHex(_scalarLMinus2Hex);
        final tTwo = Tweak.fromBytes(_scalarFromU8(2));
        final kpWrapped = kpLm1.tweakAdd(tTwo);
        final bndCtx = Uint8List.fromList(utf8.encode('boundary'));
        final bndAB = kpLm1.exchange(kpLm2.publicKey(), context: bndCtx);
        final bndBA = kpLm2.exchange(kpLm1.publicKey(), context: bndCtx);

        try {
          expect(kpSame, equals(kpA));
          expect(kpWrapped.publicKey(), equals(pk1));
          expect(bndAB, equals(bndBA));
        } finally {
          zeroTw.dispose();
          kpSame.dispose();
          kpLm1.dispose();
          kpLm2.dispose();
          tTwo.dispose();
          kpWrapped.dispose();
          bndAB.dispose();
          bndBA.dispose();
        }

        // Tweak cancellation (-sk mod l) throws InvalidSecretKeyException.
        final skACopy = kpA.secretKey();
        final scA = skACopy.toScalar();
        final negScA = -scA;
        final cancelTw = Tweak.fromScalar(negScA);
        try {
          expect(
            () => kpA.tweakAdd(cancelTw),
            throwsA(isA<InvalidSecretKeyException>()),
          );
        } finally {
          skACopy.dispose();
          scA.dispose();
          negScA.dispose();
          cancelTw.dispose();
        }

        // Context separation across "", "\x00", 8 zero bytes, "ctx-a", "ctx-b".
        final contexts = <Uint8List?>[
          null,
          Uint8List.fromList(const [0x00]),
          Uint8List(8),
          Uint8List.fromList(utf8.encode('ctx-a')),
          Uint8List.fromList(utf8.encode('ctx-b')),
        ];
        final derived = contexts
            .map((c) => kpA.exchange(kpB.publicKey(), context: c))
            .toList();
        try {
          for (var i = 0; i < derived.length; i++) {
            for (var j = i + 1; j < derived.length; j++) {
              expect(derived[i], isNot(equals(derived[j])));
            }
          }
        } finally {
          for (final d in derived) {
            d.dispose();
          }
        }

        // Invalid output lengths & exception hierarchy.
        expect(
          () => deriveKey(sk3, pk3, 0),
          throwsA(
            allOf(
              isA<InvalidOutputLengthException>(),
              isA<X448DecafException>(),
              isA<Decaf448Exception>(),
              isNot(isA<InvalidSecretKeyException>()),
            ),
          ),
        );
        expect(
          () => deriveKey(sk3, pk3, -5),
          throwsA(isA<InvalidOutputLengthException>()),
        );
        expect(
          () => deriveKeyInto(sk3, pk3, Uint8List(0)),
          throwsA(isA<InvalidOutputLengthException>()),
        );

        // Invalid secret keys, wide seeds, lengths, and RFC 9496 B.2 public keys.
        for (final badSk in <Uint8List>[
          Uint8List(56),
          decodeHex(_scalarLHex),
          decodeHex(_scalarLPlus1Hex),
          decodeHex(_scalarPow446Hex),
          Uint8List(56)..fillRange(0, 56, 0xff),
        ]) {
          expect(
            () => KeyPair.fromBytes(badSk),
            throwsA(isA<InvalidSecretKeyException>()),
          );
        }
        expect(
          () => KeyPair.fromBytes(Uint8List(55)),
          throwsA(isA<InvalidLengthException>()),
        );
        expect(
          () => KeyPair.fromWideBytes(Uint8List(112)),
          throwsA(isA<InvalidSecretKeyException>()),
        );
        for (final badPkHex in <String>[_fieldPHex, ..._rfc9496B2InvalidHex]) {
          expect(
            () => PublicKey.fromHex(badPkHex),
            throwsA(isA<InvalidPublicKeyException>()),
          );
        }

        // Redaction, cloning, hex formatting, and deterministic disposal.
        expect(sAlice.isZero, isFalse);
        expect(sAlice.toString(), equals('SharedKey([REDACTED])'));
        expect(kpA.toString(), contains('[REDACTED]'));
        expect(sAlice.toHex().toUpperCase(), equals(sAlice.toUpperHex()));

        final sClone = sAlice.clone();
        expect(sClone, equals(sAlice));
        expect(sClone.hashCode, equals(sAlice.hashCode));
        sClone.dispose();
        expect(sClone.isClosed, isTrue);
        expect(sClone.toString(), equals('SharedKey([ZEROIZED])'));
        expect(sClone == sClone, isFalse);
        expect(sClone == sAlice, isFalse);
        expect(
          () => sClone.toBytes(),
          throwsA(isA<ClosedSharedKeyException>()),
        );

        final kpClone = kpA.clone();
        kpClone.dispose();
        expect(kpClone.isClosed, isTrue);
        expect(kpClone == kpClone, isFalse);

        final untouched = Uint8List(32)..fillRange(0, 32, 0xcc);
        expect(
          () => kpClone.deriveKeyInto(pk3, untouched),
          throwsA(isA<InvalidSecretKeyException>()),
        );
        expect(untouched, equals(Uint8List(32)..fillRange(0, 32, 0xcc)));
      } finally {
        kpATw.dispose();
        kpBTw.dispose();
        sAlice.dispose();
        sBob.dispose();
        bothAB.dispose();
        bothBA.dispose();
      }
    } finally {
      sk1.dispose();
      sk3.dispose();
      tOne.dispose();
      kpA.dispose();
      kpB.dispose();
      t1.dispose();
      t2.dispose();
    }
  });
}
