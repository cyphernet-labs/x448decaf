import 'package:decaf448/decaf448.dart';

import 'ffi.dart';

/// Machine-readable error codes for [X448DecafException] protocol failures.
enum X448DecafErrorCode {
  invalidOutputLength,
  identitySharedSecret,
  closedSharedKey,
}

/// Base exception thrown by `x448decaf-v1` protocol-specific operations.
///
/// Extends [Decaf448Exception] so callers catching `Decaf448Exception` handle
/// both key-validation and key-derivation errors uniformly, while key-validation
/// errors continue to throw [InvalidSecretKeyException], [InvalidPublicKeyException],
/// and [InvalidTweakException] directly.
class X448DecafException extends Decaf448Exception {
  final X448DecafErrorCode x448Code;

  const X448DecafException(
    this.x448Code,
    String message, [
    Decaf448ErrorCode superCode = Decaf448ErrorCode.invalidLength,
  ]) : super(superCode, message);

  /// Maps a negative `x448decaf_status_t` C ABI return code to a typed [Decaf448Exception].
  static Decaf448Exception fromStatus(int rc) {
    switch (rc) {
      case x448decafErrInvalidSecretKey:
        return const InvalidSecretKeyException();
      case x448decafErrInvalidPublicKey:
        return const InvalidPublicKeyException();
      case x448decafErrInvalidOutputLen:
        return const InvalidOutputLengthException();
      case x448decafErrIdentitySecret:
        return const IdentitySharedSecretException();
      default:
        throw StateError('Unexpected libx448decaf status code: $rc');
    }
  }

  @override
  String toString() => 'X448DecafException(${x448Code.name}): $message';
}

/// Thrown when the requested derived key output length is less than `1` byte.
final class InvalidOutputLengthException extends X448DecafException {
  const InvalidOutputLengthException([
    String message = 'Invalid derived key output length (must be at least 1 byte)',
  ]) : super(
         X448DecafErrorCode.invalidOutputLength,
         message,
         Decaf448ErrorCode.invalidLength,
       );
}

/// Thrown if the computed Diffie-Hellman shared point equals the group identity element.
final class IdentitySharedSecretException extends X448DecafException {
  const IdentitySharedSecretException([
    String message =
        'Computed Diffie-Hellman shared point equaled the identity element',
  ]) : super(
         X448DecafErrorCode.identitySharedSecret,
         message,
         Decaf448ErrorCode.invalidElement,
       );
}

/// Thrown when attempting to read or use a [SharedKey] that has already been zeroized.
final class ClosedSharedKeyException extends X448DecafException {
  const ClosedSharedKeyException([
    String message = 'SharedKey has been zeroized',
  ]) : super(
         X448DecafErrorCode.closedSharedKey,
         message,
         Decaf448ErrorCode.invalidSecretKey,
       );
}
