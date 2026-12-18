import 'dart:ffi';
import 'dart:typed_data';

import 'package:decaf448/decaf448.dart' as decaf;

import 'error.dart';
import 'ffi.dart';
import 'keys.dart';

/// Overwrites all bytes in [bytes] with zeros in place.
void zeroize(Uint8List bytes) => decaf.zeroize(bytes);

/// Overwrites [byteLen] bytes starting at [ptr] with zeros via `x448decaf_zeroize`.
void zeroizePointer(Pointer<Void> ptr, int byteLen) {
  if (ptr == nullptr || byteLen <= 0) return;
  X448DecafFfi.zeroize(ptr, byteLen);
}

(Pointer<Uint8>, int) _stageContext(
  decaf.ScratchArena arena,
  Uint8List? context,
) {
  if (context == null || context.isEmpty) {
    return (nullptr, 0);
  }
  final ptr = arena.allocBytes(context.length);
  ptr.asTypedList(context.length).setAll(0, context);
  return (ptr, context.length);
}

/// Performs a symmetric `x448decaf-v1` key exchange and returns an off-heap
/// 32-byte [SharedKey].
///
/// Always derives `pk_self = sk * G` internally so both public keys are
/// authentically bound into the SHAKE256 transcript, passes [sk]'s off-heap
/// pointer directly without Dart-heap staging, and wipes/frees the output
/// buffer on error.
SharedKey exchange(
  decaf.SecretKey sk,
  decaf.PublicKey peerPk, {
  Uint8List? context,
}) => sk.withPointer((skPtr) {
  final out = decaf.SecretPointer.allocate(sharedKeyLen);
  try {
    final rc = decaf.withWipedScratch((arena) {
      final pkPtr = arena.stageFixed<decaf.Decaf448PubkeyStruct>(
        peerPk.toBytes(),
        decaf.publicKeyLen,
      );
      final (ctxPtr, ctxLen) = _stageContext(arena, context);
      return out.withPointer(
        () => const ClosedSharedKeyException(),
        (outPtr) => X448DecafFfi.exchange(
          outPtr.cast<X448DecafSharedKeyStruct>(),
          skPtr,
          pkPtr,
          ctxPtr,
          ctxLen,
        ),
      );
    });
    if (rc != x448decafOk) {
      out.close();
      throw X448DecafException.fromStatus(rc);
    }
    return SharedKey.fromSecretPointerInternal(out);
  } on Object {
    out.close();
    rethrow;
  }
});

/// Performs a symmetric `x448decaf-v1` key exchange and fills [out]
/// (`out.isNotEmpty`) with domain-separated SHAKE256 key material.
///
/// Distinct output lengths are bound into the transcript via `u64_le(out.length)`
/// and produce cryptographically independent streams (never prefixes of one
/// another). Throws [InvalidOutputLengthException] if `out.isEmpty`, and leaves
/// [out] completely untouched on any error.
void deriveKeyInto(
  decaf.SecretKey sk,
  decaf.PublicKey peerPk,
  Uint8List out, {
  Uint8List? context,
}) {
  if (sk.isClosed) {
    throw const decaf.InvalidSecretKeyException('SecretKey has been zeroized');
  }
  if (out.isEmpty) {
    throw const InvalidOutputLengthException();
  }

  sk.withPointer((skPtr) {
    decaf.withWipedScratch((arena) {
      final pkPtr = arena.stageFixed<decaf.Decaf448PubkeyStruct>(
        peerPk.toBytes(),
        decaf.publicKeyLen,
      );
      final (ctxPtr, ctxLen) = _stageContext(arena, context);
      final outPtr = arena.allocBytes(out.length);
      final rc = X448DecafFfi.deriveKey(
        outPtr,
        out.length,
        skPtr,
        pkPtr,
        ctxPtr,
        ctxLen,
      );
      if (rc != x448decafOk) {
        throw X448DecafException.fromStatus(rc);
      }
      out.setAll(0, outPtr.asTypedList(out.length));
    });
  });
}

/// Performs a symmetric `x448decaf-v1` key exchange and returns [length]
/// (`>= 1`) bytes of domain-separated SHAKE256 key material.
///
/// Callers should wipe the returned [Uint8List] via [zeroize] when no longer needed.
Uint8List deriveKey(
  decaf.SecretKey sk,
  decaf.PublicKey peerPk,
  int length, {
  Uint8List? context,
}) {
  if (sk.isClosed) {
    throw const decaf.InvalidSecretKeyException('SecretKey has been zeroized');
  }
  if (length <= 0) {
    throw const InvalidOutputLengthException();
  }
  final out = Uint8List(length);
  try {
    deriveKeyInto(sk, peerPk, out, context: context);
    return out;
  } on Object {
    zeroize(out);
    rethrow;
  }
}

/// Performs a symmetric `x448decaf-v1` key exchange directly on a shared `decaf448` [decaf.KeyPair].
SharedKey exchangeKeyPair(
  decaf.KeyPair kp,
  decaf.PublicKey peerPk, {
  Uint8List? context,
}) {
  final sk = kp.secretKey();
  try {
    return exchange(sk, peerPk, context: context);
  } finally {
    sk.close();
  }
}

/// Performs a symmetric `x448decaf-v1` key derivation into [out] directly on a shared `decaf448` [decaf.KeyPair].
void deriveKeyPairInto(
  decaf.KeyPair kp,
  decaf.PublicKey peerPk,
  Uint8List out, {
  Uint8List? context,
}) {
  if (kp.isClosed) {
    throw const decaf.InvalidSecretKeyException('SecretKey has been zeroized');
  }
  if (out.isEmpty) {
    throw const InvalidOutputLengthException();
  }
  final sk = kp.secretKey();
  try {
    deriveKeyInto(sk, peerPk, out, context: context);
  } finally {
    sk.close();
  }
}

/// Performs a symmetric `x448decaf-v1` key derivation directly on a shared `decaf448` [decaf.KeyPair].
Uint8List deriveKeyPair(
  decaf.KeyPair kp,
  decaf.PublicKey peerPk,
  int length, {
  Uint8List? context,
}) {
  if (kp.isClosed) {
    throw const decaf.InvalidSecretKeyException('SecretKey has been zeroized');
  }
  if (length <= 0) {
    throw const InvalidOutputLengthException();
  }
  final out = Uint8List(length);
  try {
    deriveKeyPairInto(kp, peerPk, out, context: context);
    return out;
  } on Object {
    zeroize(out);
    rethrow;
  }
}
