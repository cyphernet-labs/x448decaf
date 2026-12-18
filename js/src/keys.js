import {
  CUSTOM_INSPECT,
  Decaf448Error,
  KeyPair as DecafKeyPair,
  PublicKey,
  SecretKey,
  Tweak,
  ctEq,
  ctIsZero,
  encodeHexLower,
  encodeHexUpper,
  secretFinalizer,
  zeroize,
} from 'decaf448';
import { X448DECAF_SHARED_KEY_LEN } from './_wasm.js';
import { ErrorCode, X448DecafError } from './error.js';
import { deriveKey, deriveKeyInto, exchange } from './x448decaf.js';

const PRIVATE_CTOR = Symbol('x448decaf.keysCtor');
const EMPTY_CONTEXT = new Uint8Array(0);

function registerSecret(target, bytes) {
  secretFinalizer?.register(target, bytes, target);
}

/**
 * Default 32-byte (256-bit) symmetric shared key derived by `exchange()` or
 * `KeyPair.exchange()`.
 *
 * Cannot be constructed directly (enforcing KDF-only output), supports
 * constant-time `equals()`, redacted `toString()` / `util.inspect`, explicit
 * `.zeroize()`, `[Symbol.dispose]()` (`using`), and `FinalizationRegistry` cleanup.
 */
export class SharedKey {
  static LEN = X448DECAF_SHARED_KEY_LEN;

  #bytes;
  #zeroized = false;

  constructor(token, validatedBytes) {
    if (token !== PRIVATE_CTOR) {
      throw new TypeError(
        'SharedKey cannot be instantiated directly; use exchange() or KeyPair.exchange()',
      );
    }
    this.#bytes = validatedBytes;
    registerSecret(this, this.#bytes);
  }

  #requireLive() {
    if (this.#zeroized) {
      throw new X448DecafError('ZEROIZED', 'SharedKey has been zeroized');
    }
    return this.#bytes;
  }

  static _fromValidatedBytes(bytes) {
    return new SharedKey(PRIVATE_CTOR, bytes);
  }

  toBytes() {
    return this.#requireLive().slice();
  }

  toHex() {
    return encodeHexLower(this.#requireLive());
  }

  toUpperHex() {
    return encodeHexUpper(this.#requireLive());
  }

  isZero() {
    return ctIsZero(this.#bytes);
  }

  clone() {
    return new SharedKey(PRIVATE_CTOR, this.#requireLive().slice());
  }

  equals(other) {
    if (!(other instanceof SharedKey)) return false;
    if (this.#zeroized || other.#zeroized) return false;
    return ctEq(this.#bytes, other.#bytes);
  }

  zeroize() {
    if (!this.#zeroized) {
      zeroize(this.#bytes);
      secretFinalizer?.unregister(this);
      this.#zeroized = true;
    }
  }

  [Symbol.dispose]() {
    this.zeroize();
  }

  toString() {
    return this.#zeroized ? 'SharedKey([ZEROIZED])' : 'SharedKey([REDACTED])';
  }

  [CUSTOM_INSPECT]() {
    return this.toString();
  }
}

/**
 * Validated Decaf448 key pair wrapping `decaf448.KeyPair` with `x448decaf-v1`
 * Diffie-Hellman key exchange, variable-length SHAKE256 key derivation, and
 * homomorphic additive key tweaking.
 */
export class KeyPair {
  #inner;
  #zeroized = false;

  constructor(token, inner) {
    if (token !== PRIVATE_CTOR) {
      throw new TypeError(
        'Use KeyPair.fromSecretKey / KeyPair.fromBytes / KeyPair.fromWideBytes / KeyPair.fromDecaf',
      );
    }
    this.#inner = inner;
  }

  #requireLive() {
    if (this.#zeroized) {
      throw new Decaf448Error(ErrorCode.INVALID_SECRET_KEY, 'KeyPair has been zeroized');
    }
    return this.#inner;
  }

  static fromDecaf(kp) {
    if (kp instanceof KeyPair) {
      return kp.clone();
    }
    if (kp instanceof DecafKeyPair) {
      return new KeyPair(PRIVATE_CTOR, kp.clone());
    }
    throw new TypeError('kp must be a decaf448.KeyPair or x448decaf.KeyPair');
  }

  toDecaf() {
    return this.#requireLive().clone();
  }

  static fromSecretKey(secretKey) {
    if (secretKey instanceof SecretKey) {
      return new KeyPair(PRIVATE_CTOR, DecafKeyPair.fromSecretKey(secretKey));
    }
    if (secretKey instanceof PublicKey) {
      throw new TypeError('expected SecretKey or 56-byte Uint8Array, got PublicKey');
    }
    if (secretKey instanceof Uint8Array) {
      return new KeyPair(PRIVATE_CTOR, DecafKeyPair.fromBytes(secretKey));
    }
    throw new TypeError('secretKey must be a SecretKey or 56-byte Uint8Array');
  }

  static fromBytes(bytes) {
    return new KeyPair(PRIVATE_CTOR, DecafKeyPair.fromBytes(bytes));
  }

  static fromSlice(bytes) {
    return KeyPair.fromBytes(bytes);
  }

  static fromWideBytes(wideBytes) {
    return new KeyPair(PRIVATE_CTOR, DecafKeyPair.fromWideBytes(wideBytes));
  }

  static fromBytesWide(wideBytes) {
    return KeyPair.fromWideBytes(wideBytes);
  }

  static fromHex(hex) {
    return new KeyPair(PRIVATE_CTOR, DecafKeyPair.fromHex(hex));
  }

  secretKey() {
    return this.#requireLive().secretKey();
  }

  publicKey() {
    return this.#inner.publicKey();
  }

  exchange(peerPk, context = EMPTY_CONTEXT) {
    const sk = this.#requireLive().secretKey();
    try {
      return exchange(sk, peerPk, context);
    } finally {
      sk.zeroize();
    }
  }

  deriveKey(peerPk, length, context = EMPTY_CONTEXT) {
    const sk = this.#requireLive().secretKey();
    try {
      return deriveKey(sk, peerPk, length, context);
    } finally {
      sk.zeroize();
    }
  }

  deriveKeyInto(peerPk, out, context = EMPTY_CONTEXT) {
    const sk = this.#requireLive().secretKey();
    try {
      return deriveKeyInto(sk, peerPk, out, context);
    } finally {
      sk.zeroize();
    }
  }

  tweakAdd(tweak) {
    if (tweak instanceof SecretKey) {
      throw new TypeError('expected Tweak or 56-byte Uint8Array, got SecretKey');
    }
    if (tweak instanceof PublicKey) {
      throw new TypeError('expected Tweak or 56-byte Uint8Array, got PublicKey');
    }
    if (!(tweak instanceof Tweak) && !(tweak instanceof Uint8Array)) {
      throw new TypeError('tweak must be a Tweak or 56-byte Uint8Array');
    }

    const inner = this.#requireLive();
    if (tweak instanceof Tweak) {
      return new KeyPair(PRIVATE_CTOR, inner.tweakAdd(tweak));
    }

    const parsedTweak = Tweak.fromBytes(tweak);
    try {
      return new KeyPair(PRIVATE_CTOR, inner.tweakAdd(parsedTweak));
    } finally {
      parsedTweak.zeroize();
    }
  }

  clone() {
    return new KeyPair(PRIVATE_CTOR, this.#requireLive().clone());
  }

  equals(other) {
    if (!(other instanceof KeyPair)) return false;
    if (this.#zeroized || other.#zeroized) return false;
    return this.#inner.equals(other.#inner);
  }

  zeroize() {
    this.#inner.zeroize();
    this.#zeroized = true;
  }

  [Symbol.dispose]() {
    this.zeroize();
  }

  toString() {
    return this.#inner.toString();
  }

  [CUSTOM_INSPECT]() {
    return this.toString();
  }
}

export const Keypair = KeyPair;
