import 'dart:ffi';

import 'package:decaf448/decaf448.dart';

/// Asset identifier bound by `hook/build.dart` for `@Native` declarations.
const String x448decafAssetId = 'package:x448decaf/src/ffi.dart';

/// Domain separation tag absorbed at the start of every `x448decaf-v1` transcript.
const String domainTag = 'x448decaf-v1';

/// Default derived symmetric shared key length in bytes (`32` bytes / 256 bits).
const int sharedKeyLen = 32;

/// C ABI `X448DECAF_OK` status code (`0`).
const int x448decafOk = 0;

/// C ABI `X448DECAF_ERR_NULL_PTR` status code (`-1`).
const int x448decafErrNullPtr = -1;

/// C ABI `X448DECAF_ERR_INVALID_SECRET_KEY` status code (`-2`).
const int x448decafErrInvalidSecretKey = -2;

/// C ABI `X448DECAF_ERR_INVALID_PUBLIC_KEY` status code (`-3`).
const int x448decafErrInvalidPublicKey = -3;

/// C ABI `X448DECAF_ERR_INVALID_OUTPUT_LEN` status code (`-4`).
const int x448decafErrInvalidOutputLen = -4;

/// C ABI `X448DECAF_ERR_IDENTITY_SECRET` status code (`-5`).
const int x448decafErrIdentitySecret = -5;

/// Native C struct `x448decaf_shared_key_t` (`{ uint8_t bytes[32]; }`).
final class X448DecafSharedKeyStruct extends Struct {
  @Array(32)
  external Array<Uint8> bytes;
}

/// Verified C ABI struct byte sizes matching `include/x448decaf.h`.
abstract final class X448DecafLayouts {
  static final int seckeySize = Decaf448Layouts.seckeySize;
  static final int pubkeySize = Decaf448Layouts.pubkeySize;
  static final int sharedKeySize = _verify(
    'x448decaf_shared_key_t',
    sizeOf<X448DecafSharedKeyStruct>(),
    sharedKeyLen,
  );

  static int _verify(String name, int actual, int expected) {
    if (actual != expected) {
      throw StateError(
        'ABI size mismatch for $name: expected $expected, got $actual',
      );
    }
    return actual;
  }
}

@Native<
  Int Function(
    Pointer<X448DecafSharedKeyStruct>,
    Pointer<Decaf448SeckeyStruct>,
    Pointer<Decaf448PubkeyStruct>,
    Pointer<Uint8>,
    Size,
  )
>(
  assetId: x448decafAssetId,
  symbol: 'x448decaf_exchange',
  isLeaf: true,
)
external int _exchange(
  Pointer<X448DecafSharedKeyStruct> out,
  Pointer<Decaf448SeckeyStruct> sk,
  Pointer<Decaf448PubkeyStruct> peerPk,
  Pointer<Uint8> context,
  int contextLen,
);

@Native<
  Int Function(
    Pointer<Uint8>,
    Size,
    Pointer<Decaf448SeckeyStruct>,
    Pointer<Decaf448PubkeyStruct>,
    Pointer<Uint8>,
    Size,
  )
>(
  assetId: x448decafAssetId,
  symbol: 'x448decaf_derive_key',
  isLeaf: true,
)
external int _deriveKey(
  Pointer<Uint8> out,
  int outLen,
  Pointer<Decaf448SeckeyStruct> sk,
  Pointer<Decaf448PubkeyStruct> peerPk,
  Pointer<Uint8> context,
  int contextLen,
);

@Native<Void Function(Pointer<Void>, Size)>(
  assetId: x448decafAssetId,
  symbol: 'x448decaf_zeroize',
  isLeaf: true,
)
external void _zeroize(Pointer<Void> ptr, int len);

/// Low-level leaf FFI bindings to all 3 exported C ABI symbols in `libx448decaf`.
abstract final class X448DecafFfi {
  static int exchange(
    Pointer<X448DecafSharedKeyStruct> out,
    Pointer<Decaf448SeckeyStruct> sk,
    Pointer<Decaf448PubkeyStruct> peerPk,
    Pointer<Uint8> context,
    int contextLen,
  ) => _exchange(out, sk, peerPk, context, contextLen);

  static int deriveKey(
    Pointer<Uint8> out,
    int outLen,
    Pointer<Decaf448SeckeyStruct> sk,
    Pointer<Decaf448PubkeyStruct> peerPk,
    Pointer<Uint8> context,
    int contextLen,
  ) => _deriveKey(out, outLen, sk, peerPk, context, contextLen);

  static void zeroize(Pointer<Void> ptr, int len) => _zeroize(ptr, len);
}
