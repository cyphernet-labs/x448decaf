import {
  KeyPair as DecafKeyPair,
  PUBLIC_KEY_LEN,
  PublicKey,
  SECRET_KEY_LEN,
  SecretKey,
  requireFixedBytes,
  zeroize,
} from 'decaf448';
import {
  LAYOUTS,
  NULL_PTR,
  X448DECAF_OK,
  X448DECAF_SHARED_KEY_LEN,
  withScratch,
} from './_wasm.js';
import { X448DecafError, X448ErrorCode, errorFromStatus } from './error.js';
import { KeyPair, SharedKey } from './keys.js';

export const DOMAIN_TAG = 'x448decaf-v1';
export const SHARED_KEY_LEN = X448DECAF_SHARED_KEY_LEN;

const EMPTY_CONTEXT = new Uint8Array(0);
const MAX_OUTPUT_LEN = 0x7fffffff;

function borrowSecretBytes(sk) {
  if (sk instanceof SecretKey) {
    if (typeof sk._borrowBytes === 'function') {
      return { bytes: sk._borrowBytes(), owned: false };
    }
    return { bytes: sk.toBytes(), owned: true };
  }
  if (sk instanceof PublicKey) {
    throw new TypeError('expected SecretKey or 56-byte Uint8Array, got PublicKey');
  }
  if (sk instanceof Uint8Array) {
    requireFixedBytes(sk, SECRET_KEY_LEN, 'secretKey');
    return { bytes: sk, owned: false };
  }
  throw new TypeError('secretKey must be a SecretKey or 56-byte Uint8Array');
}

function borrowPublicBytes(peerPk) {
  if (peerPk instanceof PublicKey) {
    if (typeof peerPk._borrowBytes === 'function') {
      return peerPk._borrowBytes();
    }
    return peerPk.toBytes();
  }
  if (peerPk instanceof SecretKey) {
    throw new TypeError('expected PublicKey or 56-byte Uint8Array, got SecretKey');
  }
  if (peerPk instanceof Uint8Array) {
    requireFixedBytes(peerPk, PUBLIC_KEY_LEN, 'peerPublicKey');
    return peerPk;
  }
  throw new TypeError('peerPk must be a PublicKey or 56-byte Uint8Array');
}

function requireContextBytes(context) {
  if (!(context instanceof Uint8Array)) {
    throw new TypeError('context must be a Uint8Array');
  }
  return context;
}

function validateOutputLength(length) {
  if (typeof length !== 'number' || !Number.isInteger(length)) {
    throw new TypeError('length must be an integer');
  }
  if (length <= 0) {
    throw new X448DecafError(X448ErrorCode.INVALID_OUTPUT_LENGTH);
  }
  if (!Number.isSafeInteger(length) || length > MAX_OUTPUT_LEN) {
    throw new RangeError('length exceeds maximum supported buffer size');
  }
  return length;
}

function validateOutputBuffer(out) {
  if (!(out instanceof Uint8Array)) {
    throw new TypeError('out must be a Uint8Array');
  }
  if (out.length === 0) {
    throw new X448DecafError(X448ErrorCode.INVALID_OUTPUT_LENGTH);
  }
  return out;
}

/**
 * Performs a symmetric `x448decaf-v1` key exchange and returns a 32-byte `SharedKey`.
 *
 * Accepts `SecretKey` / `PublicKey` instances or canonical 56-byte `Uint8Array`
 * buffers while rejecting swapped key classes (`PublicKey` as `sk` or `SecretKey`
 * as `peerPk`) with `TypeError`.
 */
export function exchange(sk, peerPk, context = EMPTY_CONTEXT) {
  const { bytes: skBytes, owned } = borrowSecretBytes(sk);
  try {
    const pkBytes = borrowPublicBytes(peerPk);
    const ctxBytes = requireContextBytes(context);

    const sharedBytes = withScratch((arena, exp) => {
      const skPtr = arena.writeStructBytes(LAYOUTS.decaf448_seckey_t, skBytes);
      const pkPtr = arena.writeStructBytes(LAYOUTS.decaf448_pubkey_t, pkBytes);
      const ctxPtr = ctxBytes.length === 0 ? NULL_PTR : arena.writeBytes(ctxBytes, 1);
      const outPtr = arena.allocStruct(LAYOUTS.x448decaf_shared_key_t);
      const rc = exp.x448decaf_exchange(outPtr, skPtr, pkPtr, ctxPtr, ctxBytes.length);
      if (rc !== X448DECAF_OK) {
        throw errorFromStatus(rc);
      }
      return arena.readBytes(outPtr, SHARED_KEY_LEN);
    });

    return SharedKey._fromValidatedBytes(sharedBytes);
  } finally {
    if (owned) {
      zeroize(skBytes);
    }
  }
}

/**
 * Performs a symmetric `x448decaf-v1` key exchange and derives `length` (`>= 1`)
 * bytes of domain-separated SHAKE256 key material.
 */
export function deriveKey(sk, peerPk, length, context = EMPTY_CONTEXT) {
  const { bytes: skBytes, owned } = borrowSecretBytes(sk);
  try {
    const pkBytes = borrowPublicBytes(peerPk);
    const outLen = validateOutputLength(length);
    const ctxBytes = requireContextBytes(context);

    return withScratch((arena, exp) => {
      const skPtr = arena.writeStructBytes(LAYOUTS.decaf448_seckey_t, skBytes);
      const pkPtr = arena.writeStructBytes(LAYOUTS.decaf448_pubkey_t, pkBytes);
      const ctxPtr = ctxBytes.length === 0 ? NULL_PTR : arena.writeBytes(ctxBytes, 1);
      const outPtr = arena.alloc(outLen, 8);
      const rc = exp.x448decaf_derive_key(
        outPtr,
        outLen,
        skPtr,
        pkPtr,
        ctxPtr,
        ctxBytes.length,
      );
      if (rc !== X448DECAF_OK) {
        throw errorFromStatus(rc);
      }
      return arena.readBytes(outPtr, outLen);
    });
  } finally {
    if (owned) {
      zeroize(skBytes);
    }
  }
}

/**
 * Performs a symmetric `x448decaf-v1` key exchange and fills `out` (`out.length >= 1`)
 * in place with domain-separated SHAKE256 key material, leaving `out` untouched on error.
 */
export function deriveKeyInto(sk, peerPk, out, context = EMPTY_CONTEXT) {
  const { bytes: skBytes, owned } = borrowSecretBytes(sk);
  try {
    const pkBytes = borrowPublicBytes(peerPk);
    const target = validateOutputBuffer(out);
    const ctxBytes = requireContextBytes(context);

    withScratch((arena, exp) => {
      const skPtr = arena.writeStructBytes(LAYOUTS.decaf448_seckey_t, skBytes);
      const pkPtr = arena.writeStructBytes(LAYOUTS.decaf448_pubkey_t, pkBytes);
      const ctxPtr = ctxBytes.length === 0 ? NULL_PTR : arena.writeBytes(ctxBytes, 1);
      const outPtr = arena.alloc(target.length, 8);
      const rc = exp.x448decaf_derive_key(
        outPtr,
        target.length,
        skPtr,
        pkPtr,
        ctxPtr,
        ctxBytes.length,
      );
      if (rc !== X448DECAF_OK) {
        throw errorFromStatus(rc);
      }
      arena.copyInto(outPtr, target);
    });

    return target;
  } finally {
    if (owned) {
      zeroize(skBytes);
    }
  }
}

/**
 * Performs a symmetric `x448decaf-v1` key exchange directly on a `decaf448.KeyPair`
 * or `x448decaf.KeyPair`.
 */
export function exchangeKeypair(kp, peerPk, context = EMPTY_CONTEXT) {
  if (kp instanceof KeyPair) {
    return kp.exchange(peerPk, context);
  }
  if (kp instanceof DecafKeyPair) {
    const sk = kp.secretKey();
    try {
      return exchange(sk, peerPk, context);
    } finally {
      sk.zeroize();
    }
  }
  throw new TypeError('kp must be a decaf448.KeyPair or x448decaf.KeyPair');
}

export const exchangeKeyPair = exchangeKeypair;

/**
 * Performs a symmetric `x448decaf-v1` key derivation directly on a `decaf448.KeyPair`
 * or `x448decaf.KeyPair`.
 */
export function deriveKeypair(kp, peerPk, length, context = EMPTY_CONTEXT) {
  if (kp instanceof KeyPair) {
    return kp.deriveKey(peerPk, length, context);
  }
  if (kp instanceof DecafKeyPair) {
    const sk = kp.secretKey();
    try {
      return deriveKey(sk, peerPk, length, context);
    } finally {
      sk.zeroize();
    }
  }
  throw new TypeError('kp must be a decaf448.KeyPair or x448decaf.KeyPair');
}

export const deriveKeyPair = deriveKeypair;

/**
 * Performs a symmetric `x448decaf-v1` key derivation into `out` directly on a
 * `decaf448.KeyPair` or `x448decaf.KeyPair`, leaving `out` untouched on error.
 */
export function deriveKeypairInto(kp, peerPk, out, context = EMPTY_CONTEXT) {
  if (kp instanceof KeyPair) {
    return kp.deriveKeyInto(peerPk, out, context);
  }
  if (kp instanceof DecafKeyPair) {
    const sk = kp.secretKey();
    try {
      return deriveKeyInto(sk, peerPk, out, context);
    } finally {
      sk.zeroize();
    }
  }
  throw new TypeError('kp must be a decaf448.KeyPair or x448decaf.KeyPair');
}

export const deriveKeyPairInto = deriveKeypairInto;
