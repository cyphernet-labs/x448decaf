import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:test/test.dart';
import 'package:x448decaf/x448decaf.dart';

const String _rfc9496B5Hex =
    '1c5bbecf4741dfaae79db72dface00eaaac502c2060934b6eaaeca6a'
    '20bd3da9e0be8777f7d02033d1b15884232281a41fc7f80eed04af5e';

void main() {
  test('C ABI struct layouts and status constants match x448decaf.h', () {
    expect(domainTag, equals('x448decaf-v1'));
    expect(sharedKeyLen, equals(32));
    expect(scalarLen, equals(56));
    expect(wideScalarLen, equals(112));
    expect(elementLen, equals(56));
    expect(secretKeyLen, equals(56));
    expect(publicKeyLen, equals(56));
    expect(tweakLen, equals(56));

    expect(x448decafOk, equals(0));
    expect(x448decafErrNullPtr, equals(-1));
    expect(x448decafErrInvalidSecretKey, equals(-2));
    expect(x448decafErrInvalidPublicKey, equals(-3));
    expect(x448decafErrInvalidOutputLen, equals(-4));
    expect(x448decafErrIdentitySecret, equals(-5));

    expect(X448DecafLayouts.seckeySize, equals(56));
    expect(X448DecafLayouts.pubkeySize, equals(56));
    expect(X448DecafLayouts.sharedKeySize, equals(32));
  });

  test('C ABI null pointer guards, error atomicity, and pointer aliasing', () {
    final pkB5 = decodeHex(_rfc9496B5Hex, expectedByteLen: 56);
    final sk = calloc<Decaf448SeckeyStruct>();
    final pk = calloc<Decaf448PubkeyStruct>();
    final ctx = calloc<Uint8>(200);
    final outEx = calloc<X448DecafSharedKeyStruct>();
    final outDk = calloc<Uint8>(48);

    try {
      sk.cast<Uint8>().value = 3;
      pk.cast<Uint8>().asTypedList(56).setAll(0, pkB5);
      final ctxBytes = ctx.asTypedList(200);
      for (var i = 0; i < 200; i++) {
        ctxBytes[i] = (i * 37 + 11) & 0xff;
      }

      outEx.cast<Uint8>().asTypedList(32).fillRange(0, 32, 0xa5);
      outDk.asTypedList(48).fillRange(0, 48, 0x5a);

      // Null pointer guards on x448decaf_exchange leave outEx untouched.
      expect(
        X448DecafFfi.exchange(nullptr, sk, pk, ctx, 200),
        equals(x448decafErrNullPtr),
      );
      expect(
        X448DecafFfi.exchange(outEx, nullptr, pk, ctx, 200),
        equals(x448decafErrNullPtr),
      );
      expect(
        X448DecafFfi.exchange(outEx, sk, nullptr, ctx, 200),
        equals(x448decafErrNullPtr),
      );
      expect(
        X448DecafFfi.exchange(outEx, sk, pk, nullptr, 1),
        equals(x448decafErrNullPtr),
      );
      expect(
        outEx.cast<Uint8>().asTypedList(32),
        equals(Uint8List(32)..fillRange(0, 32, 0xa5)),
      );

      // Null pointer and zero output length guards on x448decaf_derive_key.
      expect(
        X448DecafFfi.deriveKey(nullptr, 32, sk, pk, ctx, 200),
        equals(x448decafErrNullPtr),
      );
      expect(
        X448DecafFfi.deriveKey(outDk, 32, nullptr, pk, ctx, 200),
        equals(x448decafErrNullPtr),
      );
      expect(
        X448DecafFfi.deriveKey(outDk, 32, sk, nullptr, ctx, 200),
        equals(x448decafErrNullPtr),
      );
      expect(
        X448DecafFfi.deriveKey(outDk, 32, sk, pk, nullptr, 5),
        equals(x448decafErrNullPtr),
      );
      expect(
        X448DecafFfi.deriveKey(outDk, 0, sk, pk, nullptr, 0),
        equals(x448decafErrInvalidOutputLen),
      );
      expect(
        outDk.asTypedList(48),
        equals(Uint8List(48)..fillRange(0, 48, 0x5a)),
      );

      // NULL context with contextLen == 0 matches non-NULL empty context.
      final outNullCtx = calloc<X448DecafSharedKeyStruct>();
      final outPtrCtx = calloc<X448DecafSharedKeyStruct>();
      try {
        expect(
          X448DecafFfi.exchange(outNullCtx, sk, pk, nullptr, 0),
          equals(x448decafOk),
        );
        expect(
          X448DecafFfi.exchange(outPtrCtx, sk, pk, ctx, 0),
          equals(x448decafOk),
        );
        expect(
          outNullCtx.cast<Uint8>().asTypedList(32),
          equals(outPtrCtx.cast<Uint8>().asTypedList(32)),
        );
      } finally {
        calloc.free(outNullCtx);
        calloc.free(outPtrCtx);
      }

      // Simultaneous in-place aliasing across [sk(56) | pk(56) | ctx(200)].
      final ref312 = calloc<Uint8>(312);
      final arena = calloc<Uint8>(344);
      try {
        expect(
          X448DecafFfi.deriveKey(ref312, 312, sk, pk, ctx, 200),
          equals(x448decafOk),
        );

        final arenaSlice = arena.asTypedList(344);
        arenaSlice.fillRange(0, 344, 0xbb);
        arenaSlice.setRange(16, 72, sk.cast<Uint8>().asTypedList(56));
        arenaSlice.setRange(72, 128, pkB5);
        arenaSlice.setRange(128, 328, ctxBytes);

        final pOut = arena + 16;
        final pSk = (arena + 16).cast<Decaf448SeckeyStruct>();
        final pPk = (arena + 72).cast<Decaf448PubkeyStruct>();
        final pCtx = arena + 128;

        expect(
          X448DecafFfi.deriveKey(pOut, 312, pSk, pPk, pCtx, 200),
          equals(x448decafOk),
        );
        expect(
          arenaSlice.sublist(16, 328),
          equals(ref312.asTypedList(312)),
        );
        expect(
          arenaSlice.sublist(0, 16),
          equals(Uint8List(16)..fillRange(0, 16, 0xbb)),
        );
        expect(
          arenaSlice.sublist(328, 344),
          equals(Uint8List(16)..fillRange(0, 16, 0xbb)),
        );

        X448DecafFfi.zeroize(nullptr, 0);
        X448DecafFfi.zeroize(nullptr, 64);
        zeroizePointer((arena + 16).cast<Void>(), 312);
        expect(arenaSlice.sublist(16, 328), equals(Uint8List(312)));
      } finally {
        calloc.free(ref312);
        calloc.free(arena);
      }
    } finally {
      calloc.free(sk);
      calloc.free(pk);
      calloc.free(ctx);
      calloc.free(outEx);
      calloc.free(outDk);
    }
  });
}
