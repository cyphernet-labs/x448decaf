import {
  Decaf448Error,
  KeyPair as Decaf448KeyPair,
  PublicKey,
  SecretKey,
  Tweak,
} from 'decaf448';

export {
  CUSTOM_INSPECT,
  Decaf448Error,
  ELEMENT_LEN,
  Element,
  PUBLIC_KEY_LEN,
  PublicKey,
  SCALAR_LEN,
  SECRET_KEY_LEN,
  Scalar,
  SecretKey,
  TWEAK_LEN,
  Tweak,
  WIDE_SCALAR_LEN,
  compareBytesLex,
  ctEq,
  ctIsZero,
  decodeHex,
  encodeHex,
  encodeHexLower,
  encodeHexUpper,
  orderPublicKeys,
  requireFixedBytes,
  requireUint8Array,
  secretFinalizer,
  sortPublicKeys,
  zeroize,
} from 'decaf448';

export type { Decaf448KeyPair };

export declare const DOMAIN_TAG = 'x448decaf-v1';
export declare const SHARED_KEY_LEN = 32;

export declare const X448ErrorCode: Readonly<{
  INVALID_SCALAR: 'INVALID_SCALAR';
  INVALID_ELEMENT: 'INVALID_ELEMENT';
  INVALID_SECRET_KEY: 'INVALID_SECRET_KEY';
  INVALID_PUBLIC_KEY: 'INVALID_PUBLIC_KEY';
  INVALID_TWEAK: 'INVALID_TWEAK';
  INVALID_LENGTH: 'INVALID_LENGTH';
  INVALID_HEX: 'INVALID_HEX';
  INVALID_OUTPUT_LENGTH: 'INVALID_OUTPUT_LENGTH';
  IDENTITY_SHARED_SECRET: 'IDENTITY_SHARED_SECRET';
}>;

export declare const ErrorCode: typeof X448ErrorCode;

export type X448ErrorCodeValue = (typeof X448ErrorCode)[keyof typeof X448ErrorCode];
export type ErrorCodeValue = X448ErrorCodeValue;

export declare class X448DecafError extends Decaf448Error {
  constructor(
    code: string,
    message?: string,
    details?: { expected?: number; actual?: number },
  );
  static fromStatus(rc: number): Decaf448Error;
}

export declare function initSync(
  wasmSource: BufferSource | WebAssembly.Module,
  decaf448WasmSource?: BufferSource | WebAssembly.Module,
): WebAssembly.Exports;
export declare function isInitialized(): boolean;

export declare class SharedKey {
  private constructor();
  static readonly LEN = 32;
  toBytes(): Uint8Array;
  toHex(): string;
  toUpperHex(): string;
  isZero(): boolean;
  clone(): SharedKey;
  equals(other: unknown): boolean;
  zeroize(): void;
  [Symbol.dispose](): void;
  toString(): string;
}

export declare class KeyPair {
  private constructor();
  static fromDecaf(kp: Decaf448KeyPair | KeyPair): KeyPair;
  toDecaf(): Decaf448KeyPair;
  static fromSecretKey(secretKey: SecretKey | Uint8Array): KeyPair;
  static fromBytes(bytes: Uint8Array): KeyPair;
  static fromSlice(bytes: Uint8Array): KeyPair;
  static fromWideBytes(wideBytes: Uint8Array): KeyPair;
  static fromBytesWide(wideBytes: Uint8Array): KeyPair;
  static fromHex(hex: string): KeyPair;
  secretKey(): SecretKey;
  publicKey(): PublicKey;
  exchange(peerPk: PublicKey | Uint8Array, context?: Uint8Array): SharedKey;
  deriveKey(peerPk: PublicKey | Uint8Array, length: number, context?: Uint8Array): Uint8Array;
  deriveKeyInto(
    peerPk: PublicKey | Uint8Array,
    out: Uint8Array,
    context?: Uint8Array,
  ): Uint8Array;
  tweakAdd(tweak: Tweak | Uint8Array): KeyPair;
  clone(): KeyPair;
  equals(other: unknown): boolean;
  zeroize(): void;
  [Symbol.dispose](): void;
  toString(): string;
}

export declare const Keypair: typeof KeyPair;

export declare function exchange(
  sk: SecretKey | Uint8Array,
  peerPk: PublicKey | Uint8Array,
  context?: Uint8Array,
): SharedKey;

export declare function deriveKey(
  sk: SecretKey | Uint8Array,
  peerPk: PublicKey | Uint8Array,
  length: number,
  context?: Uint8Array,
): Uint8Array;

export declare function deriveKeyInto(
  sk: SecretKey | Uint8Array,
  peerPk: PublicKey | Uint8Array,
  out: Uint8Array,
  context?: Uint8Array,
): Uint8Array;

export declare function exchangeKeypair(
  kp: Decaf448KeyPair | KeyPair,
  peerPk: PublicKey | Uint8Array,
  context?: Uint8Array,
): SharedKey;
export declare const exchangeKeyPair: typeof exchangeKeypair;

export declare function deriveKeypair(
  kp: Decaf448KeyPair | KeyPair,
  peerPk: PublicKey | Uint8Array,
  length: number,
  context?: Uint8Array,
): Uint8Array;
export declare const deriveKeyPair: typeof deriveKeypair;

export declare function deriveKeypairInto(
  kp: Decaf448KeyPair | KeyPair,
  peerPk: PublicKey | Uint8Array,
  out: Uint8Array,
  context?: Uint8Array,
): Uint8Array;
export declare const deriveKeyPairInto: typeof deriveKeypairInto;
