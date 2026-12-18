import 'dart:ffi';
import 'dart:typed_data';

import 'package:decaf448/decaf448.dart' as decaf;

import 'error.dart';
import 'ffi.dart';
import 'x448decaf_impl.dart';

/// Default 32-byte (256-bit) symmetric shared key derived by [exchange] or
/// [KeyPair.exchange].
///
/// Stored off-heap in a [decaf.SecretPointer] wiped via `decaf448_zeroize` on
/// deterministic [close]/[dispose]/[zeroize] or Dart GC `Finalizer` cleanup,
/// compared in constant time, and redacted in [toString].
final class SharedKey {
  static const int len = sharedKeyLen;

  final decaf.SecretPointer _secret;

  SharedKey._(this._secret);

  /// Internal constructor used by `exchange` after successful FFI derivation.
  factory SharedKey.fromSecretPointerInternal(decaf.SecretPointer sp) =>
      SharedKey._(sp);

  /// Whether this [SharedKey] has been zeroized and freed.
  bool get isClosed => _secret.isClosed;

  /// Invokes [block] with the off-heap `x448decaf_shared_key_t*` pointer, or
  /// throws [ClosedSharedKeyException] if already zeroized.
  R withPointer<R>(R Function(Pointer<X448DecafSharedKeyStruct> ptr) block) =>
      _secret.withPointer(
        () => const ClosedSharedKeyException(),
        (ptr) => block(ptr.cast<X448DecafSharedKeyStruct>()),
      );

  /// Whether all 32 bytes equal zero in constant time.
  bool get isZero => withPointer(
    (ptr) => decaf.ctIsZero(ptr.cast<Uint8>().asTypedList(sharedKeyLen)),
  );

  /// Returns a fresh 32-byte copy of this shared key.
  ///
  /// Callers should call [zeroize] on the returned [Uint8List] when done.
  Uint8List toBytes() => _secret.toBytes(() => const ClosedSharedKeyException());

  /// Encodes this shared key as a 64-character lowercase hexadecimal string.
  String toHex() {
    final raw = toBytes();
    try {
      return decaf.encodeHexLower(raw);
    } finally {
      decaf.zeroizeBytes(raw);
    }
  }

  /// Encodes this shared key as a 64-character uppercase hexadecimal string.
  String toUpperHex() {
    final raw = toBytes();
    try {
      return decaf.encodeHexUpper(raw);
    } finally {
      decaf.zeroizeBytes(raw);
    }
  }

  /// Creates an independent off-heap copy of this shared key.
  SharedKey copy() => SharedKey._(
    _secret.clone(() => const ClosedSharedKeyException()),
  );

  /// Alias for [copy].
  SharedKey clone() => copy();

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return !isClosed;
    if (other is! SharedKey || isClosed || other.isClosed) return false;
    return withPointer(
      (ptrA) => other.withPointer(
        (ptrB) => decaf.ctEq(
          ptrA.cast<Uint8>().asTypedList(sharedKeyLen),
          ptrB.cast<Uint8>().asTypedList(sharedKeyLen),
        ),
      ),
    );
  }

  @override
  int get hashCode {
    final raw = toBytes();
    try {
      return Object.hashAll(raw);
    } finally {
      decaf.zeroizeBytes(raw);
    }
  }

  /// Deterministically wipes and frees this shared key's off-heap memory.
  void zeroize() => _secret.zeroize();

  /// Alias for [zeroize].
  void close() => _secret.close();

  /// Flutter-idiomatic alias for [zeroize].
  void dispose() => _secret.dispose();

  @override
  String toString() =>
      isClosed ? 'SharedKey([ZEROIZED])' : 'SharedKey([REDACTED])';
}

/// Validated Decaf448 key pair wrapping `package:decaf448`'s `KeyPair` with
/// `x448decaf-v1` Diffie-Hellman key exchange and SHAKE256 key derivation methods.
final class KeyPair {
  final decaf.KeyPair _inner;

  KeyPair._(this._inner);

  /// Constructs an independent [KeyPair] cloned from a `decaf448` [decaf.KeyPair].
  factory KeyPair.fromDecaf(decaf.KeyPair kp) => KeyPair._(kp.copy());

  /// Constructs a [KeyPair] from an independent copy of [secretKey].
  factory KeyPair.fromSecretKey(decaf.SecretKey secretKey) =>
      KeyPair._(decaf.KeyPair.fromSecretKey(secretKey));

  /// Validates 56 canonical secret-key bytes in `[1, l - 1]` and derives the paired [decaf.PublicKey].
  factory KeyPair.fromBytes(Uint8List bytes) =>
      KeyPair._(decaf.KeyPair.fromBytes(bytes));

  /// Reduces 112 uniform bytes modulo `l` (RFC 9496 Section 5.4) into a [KeyPair].
  factory KeyPair.fromWideBytes(Uint8List wideBytes) =>
      KeyPair._(decaf.KeyPair.fromWideBytes(wideBytes));

  /// Alias for [KeyPair.fromWideBytes].
  factory KeyPair.fromBytesWide(Uint8List wideBytes) =>
      KeyPair._(decaf.KeyPair.fromBytesWide(wideBytes));

  /// Decodes a 112-character hexadecimal secret key into a [KeyPair].
  factory KeyPair.fromHex(String hex) => KeyPair._(decaf.KeyPair.fromHex(hex));

  /// Whether this key pair's secret key has been zeroized.
  bool get isClosed => _inner.isClosed;

  /// Converts this key pair into an independent `decaf448` [decaf.KeyPair] copy.
  decaf.KeyPair toDecaf() => _inner.copy();

  /// Returns an independent off-heap copy of the paired [decaf.SecretKey].
  decaf.SecretKey secretKey() => _inner.secretKey();

  /// Returns the cached derived [decaf.PublicKey].
  decaf.PublicKey publicKey() => _inner.publicKey();

  /// Performs a symmetric `x448decaf-v1` key exchange against [peerPk] and
  /// returns an off-heap 32-byte [SharedKey].
  SharedKey exchange(decaf.PublicKey peerPk, {Uint8List? context}) =>
      exchangeKeyPair(_inner, peerPk, context: context);

  /// Performs a symmetric `x448decaf-v1` key exchange against [peerPk] and
  /// returns [length] (`>= 1`) bytes of SHAKE256 key material.
  Uint8List deriveKey(
    decaf.PublicKey peerPk,
    int length, {
    Uint8List? context,
  }) => deriveKeyPair(_inner, peerPk, length, context: context);

  /// Performs a symmetric `x448decaf-v1` key exchange against [peerPk] and
  /// fills [out] (`out.isNotEmpty`) with SHAKE256 key material.
  void deriveKeyInto(
    decaf.PublicKey peerPk,
    Uint8List out, {
    Uint8List? context,
  }) => deriveKeyPairInto(_inner, peerPk, out, context: context);

  /// Returns a new additively tweaked [KeyPair] `(sk + tweak mod l, pk + tweak * G)`.
  KeyPair tweakAdd(decaf.Tweak tweak) => KeyPair._(_inner.tweakAdd(tweak));

  /// Creates an independent off-heap copy of this key pair.
  KeyPair copy() => KeyPair._(_inner.copy());

  /// Alias for [copy].
  KeyPair clone() => copy();

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return !isClosed;
    if (other is! KeyPair || isClosed || other.isClosed) return false;
    return _inner == other._inner;
  }

  @override
  int get hashCode => _inner.hashCode;

  /// Deterministically wipes the paired [decaf.SecretKey].
  void zeroize() => _inner.zeroize();

  /// Alias for [zeroize].
  void close() => _inner.close();

  /// Flutter-idiomatic alias for [zeroize].
  void dispose() => _inner.dispose();

  @override
  String toString() => _inner.toString();
}

/// Naming alias matching `decaf448` and `schnorr448`'s `Keypair`.
typedef Keypair = KeyPair;
