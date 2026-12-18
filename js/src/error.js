import { Decaf448Error, ErrorCode as DecafErrorCode } from 'decaf448';
import {
  X448DECAF_ERR_IDENTITY_SECRET,
  X448DECAF_ERR_INVALID_OUTPUT_LEN,
  X448DECAF_ERR_INVALID_PUBLIC_KEY,
  X448DECAF_ERR_INVALID_SECRET_KEY,
} from './_wasm.js';

export const X448ErrorCode = Object.freeze({
  ...DecafErrorCode,
  INVALID_OUTPUT_LENGTH: 'INVALID_OUTPUT_LENGTH',
  IDENTITY_SHARED_SECRET: 'IDENTITY_SHARED_SECRET',
});

export const ErrorCode = X448ErrorCode;

const X448_CODE_MESSAGES = Object.freeze({
  [X448ErrorCode.INVALID_OUTPUT_LENGTH]:
    'invalid derived key output length (must be at least 1 byte)',
  [X448ErrorCode.IDENTITY_SHARED_SECRET]:
    'computed Diffie-Hellman shared point equaled the identity element',
});

/**
 * Error class thrown for `x448decaf-v1` protocol-specific failures
 * (`INVALID_OUTPUT_LENGTH`, `IDENTITY_SHARED_SECRET`, or zeroized `SharedKey`).
 *
 * Inherits from `Decaf448Error` so callers catching `Decaf448Error` catch both
 * `decaf448` key/encoding validation errors and `x448decaf` protocol errors,
 * while invalid secret keys, public keys, tweaks, lengths, and hex strings
 * throw `Decaf448Error` directly (matching Python semantics).
 */
export class X448DecafError extends Decaf448Error {
  constructor(code, message, details) {
    super(code, message ?? X448_CODE_MESSAGES[code], details);
  }

  static fromStatus(rc) {
    return errorFromStatus(rc);
  }
}

/**
 * Maps a `libx448decaf` C ABI negative status code onto `Decaf448Error` (for
 * key validation errors) or `X448DecafError` (for protocol/output-length errors).
 */
export function errorFromStatus(rc) {
  switch (rc) {
    case X448DECAF_ERR_INVALID_SECRET_KEY:
      return new Decaf448Error(X448ErrorCode.INVALID_SECRET_KEY);
    case X448DECAF_ERR_INVALID_PUBLIC_KEY:
      return new Decaf448Error(X448ErrorCode.INVALID_PUBLIC_KEY);
    case X448DECAF_ERR_INVALID_OUTPUT_LEN:
      return new X448DecafError(X448ErrorCode.INVALID_OUTPUT_LENGTH);
    case X448DECAF_ERR_IDENTITY_SECRET:
      return new X448DecafError(X448ErrorCode.IDENTITY_SHARED_SECRET);
    default:
      throw new Error(`unexpected libx448decaf C ABI status code: ${rc}`);
  }
}
