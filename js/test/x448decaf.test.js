import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import util from 'node:util';
import * as decaf448 from 'decaf448';
import * as x448decafPkg from 'x448decaf';
import * as x448decafWasmPkg from 'x448decaf/wasm';
import {
  CUSTOM_INSPECT,
  DOMAIN_TAG,
  Decaf448Error,
  ELEMENT_LEN,
  Element,
  ErrorCode,
  KeyPair,
  Keypair,
  PUBLIC_KEY_LEN,
  PublicKey,
  SCALAR_LEN,
  SECRET_KEY_LEN,
  SHARED_KEY_LEN,
  Scalar,
  SecretKey,
  SharedKey,
  TWEAK_LEN,
  Tweak,
  WIDE_SCALAR_LEN,
  X448DecafError,
  X448ErrorCode,
  compareBytesLex,
  ctEq,
  ctIsZero,
  decodeHex,
  deriveKey,
  deriveKeyInto,
  deriveKeyPair,
  deriveKeyPairInto,
  deriveKeypair,
  deriveKeypairInto,
  encodeHex,
  encodeHexLower,
  encodeHexUpper,
  exchange,
  exchangeKeyPair,
  exchangeKeypair,
  isInitialized,
  orderPublicKeys,
  sortPublicKeys,
  zeroize,
} from '../src/index.js';

const GROUP_ORDER_L =
  (1n << 446n) -
  13818066809895115352007386748515426880336692474882178609894547503885n;
const FIELD_PRIME_P = (1n << 448n) - (1n << 224n) - 1n;

const enc = new TextEncoder();

function bigIntToBytesLE(value, byteLen = 56) {
  const out = new Uint8Array(byteLen);
  let rem = value;
  for (let i = 0; i < byteLen; i++) {
    out[i] = Number(rem & 0xffn);
    rem >>= 8n;
  }
  assert.equal(rem, 0n);
  return out;
}

function hexBytes(expectedLen, hex) {
  const cleaned = hex.replace(/\s+/g, '');
  assert.equal(cleaned.length, expectedLen * 2);
  return decodeHex(cleaned, expectedLen);
}

function scalarFromU8(v) {
  const out = new Uint8Array(56);
  out[0] = v;
  return out;
}

function deterministicSeed(mulStep, addBias) {
  return Uint8Array.from({ length: 112 }, (_, i) => (i * mulStep + addBias) & 0xff);
}

function deterministicScalarBytes(mulStep, addBias, msb) {
  const out = new Uint8Array(56);
  for (let i = 0; i < 55; i++) {
    out[i] = (i * mulStep + addBias) & 0xff;
  }
  out[55] = msb;
  return out;
}

function referenceKdf(sBytes, pkA, pkB, outLen, context = new Uint8Array(0)) {
  const [pkLo, pkHi] = compareBytesLex(pkA, pkB) <= 0 ? [pkA, pkB] : [pkB, pkA];
  const domain = enc.encode('x448decaf-v1');
  const lens = new Uint8Array(16);
  const view = new DataView(lens.buffer);
  view.setBigUint64(0, BigInt(outLen), true);
  view.setBigUint64(8, BigInt(context.length), true);

  const hash = createHash('shake256', { outputLength: outLen });
  hash.update(domain);
  hash.update(sBytes);
  hash.update(pkLo);
  hash.update(pkHi);
  hash.update(lens);
  hash.update(context);
  return new Uint8Array(hash.digest());
}

function expectDecafOnlyError(fn, code) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof Decaf448Error, `expected Decaf448Error, got ${err}`);
    assert.equal(
      err instanceof X448DecafError,
      false,
      `expected pure Decaf448Error, got X448DecafError (${err.code})`,
    );
    assert.equal(err.code, code);
    return true;
  });
}

function expectX448Error(fn, code) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof X448DecafError, `expected X448DecafError, got ${err}`);
    assert.ok(err instanceof Decaf448Error);
    assert.ok(err instanceof Error);
    assert.equal(err.name, 'X448DecafError');
    if (code !== undefined) {
      assert.equal(err.code, code);
    }
    return true;
  });
}

// RFC 9496 Appendix B.1 generator multiples.
const RFC9496_B1 = hexBytes(
  56,
  '66666666 66666666 66666666 66666666 66666666 66666666 66666666' +
    '33333333 33333333 33333333 33333333 33333333 33333333 33333333',
);
const RFC9496_B2 = hexBytes(
  56,
  'c898eb4f 87f97c56 4c6fd61f c7e49689 314a1f81 8ec85eeb 3bd5514a' +
    'c816d387 78f69ef3 47a89fca 817e66de fdedce17 8c7cc709 b2116e75',
);
const RFC9496_B3 = hexBytes(
  56,
  'a0c09bf2 ba7208fd a0f4bfe3 d0f5b29a 54301230 6d43831b 5adc6fe7' +
    'f8596fa3 08763db1 5468323b 11cf6e4a eb8c18fe 44678f44 545a69bc',
);
const RFC9496_B5 = hexBytes(
  56,
  '1c5bbecf 4741dfaa e79db72d face00ea aac502c2 060934b6 eaaeca6a' +
    '20bd3da9 e0be8777 f7d02033 d1b15884 232281a4 1fc7f80e ed04af5e',
);
const RFC9496_B6 = hexBytes(
  56,
  '86ff0182 d40f7f9e db786251 5821bd67 bfd6165a 3c44de95 d7df79b8' +
    '779ccf64 60e3c68b 70c16aaa 280f2d7b 3f22d745 b97a8990 6cfc476c',
);
const RFC9496_B9 = hexBytes(
  56,
  '20d41d85 a18d5657 a2964032 1563bbd0 4c2ffbd0 a37a7ba4 3a4f7d26' +
    '3ce26faf 4e1f74f9 f4b590c6 9229ae57 1fe37fa6 39b5b8eb 48bd9a55',
);
const RFC9496_B15 = hexBytes(
  56,
  '841981c3 bfeec3f6 0cfeca75 d9d8dc17 f46cf010 6f2422b5 9aec580a' +
    '58f34227 2e3a5e57 5a055ddb 051390c5 4c24c6ec b1e0aceb 075f6056',
);

// All 21 invalid RFC 9496 Appendix B.2 encodings.
const RFC9496_B2_INVALID = [
  // Non-canonical field encodings (>= p).
  hexBytes(
    56,
    '8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
  ),
  hexBytes(
    56,
    '86fcc721 2bd4a0b9 80928666 dc28c444 a605ef38 e09fb569 e28d4443 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
  ),
  hexBytes(
    56,
    '866d54bd 4c4ff41a 55d4eefd beca73cb d653c7bd 3135b383 708ec0bd ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
  ),
  hexBytes(
    56,
    '4a380ccd ab9c8636 4a89e77a 464d64f9 157538cf dfa686ad c0d5ece4 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
  ),
  hexBytes(
    56,
    'f22d9d4c 945dd44d 11e0b1d3 d3d358d9 59b4844d 83b08c44 e659d79f ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
  ),
  hexBytes(
    56,
    '8cdffc68 1aa99e9c 818c8ef4 c3808b58 e86acdef 1ab68c84 77af185b ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
  ),
  hexBytes(
    56,
    '0e1c12ac 7b5920ef fbd044e8 97c57634 e2d05b5c 27f8fa3d f8a086a1 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
  ),
  // Negative field elements (LSB == 1).
  hexBytes(
    56,
    '15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795',
  ),
  hexBytes(
    56,
    '455d3802 38434ab7 40a56267 f4f46b7d 2eb2dd8e e905e51d 7b0ae8a6 cb2bae50 1e67df34 ab21fa45 946068c9 f233939b 1d9521a9 98b7cb93',
  ),
  hexBytes(
    56,
    '810b1d8e 8bf3a9c0 23294bbf d3d905a9 7531709b dc0f4239 0feedd70 10f77e98 686d400c 9c86ed25 0ceecd9d e0a18888 ffecda0f 4ea1c60d',
  ),
  hexBytes(
    56,
    'd3af9cc4 1be0e5de 83c0c627 3bedcb93 51970110 044a9a41 c7b9b226 7cdb9d7b f4dc9c2f db8bed32 87818460 4f1d9944 305a8df4 274ce301',
  ),
  hexBytes(
    56,
    '9312bcab 09009e43 30ff89c4 bc1e9e00 0d863efc 3c863d3b 6c507a40 fd2cdefd e1bf0892 b4b5ed97 80b91ed1 398fb4a7 344c605a a5efda74',
  ),
  hexBytes(
    56,
    '53d11bce 9e62a29d 63ed82ae 93761bdd 76e38c21 e2822d6e bee5eb1c 5b8a03ea f9df749e 2490eda9 d8ac27d1 f71150de 93668074 d18d1c3a',
  ),
  hexBytes(
    56,
    '697c1aed 3cd88585 15d4be8a c158b229 fe184d79 cb2b06e4 9210a6f3 a7cd537b cd9bd390 d96c4ab6 a4406da5 d9364072 6285370c fa95df80',
  ),
  // Non-square x^2.
  hexBytes(
    56,
    '58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0',
  ),
  hexBytes(
    56,
    '8ca37ee2 b15693f0 6e910cf4 3c4e32f1 d5551dda 8b1e48cb 6ddd55e4 40dbc7b2 96b60191 9a4e4069 f59239ca 247ff693 f7daa42f 086122b1',
  ),
  hexBytes(
    56,
    '982c0ec7 f43d9f97 c0a74b36 db0abd9c a6bfb981 23a90782 787242c8 a523cdc7 6df14a91 0d544711 27e7662a 1059201f 902940cd 39d57af5',
  ),
  hexBytes(
    56,
    'baa9ab82 d07ca282 b968a911 a6c3728d 74bf2fe2 58901925 787f03ee 4be7e3cb 6684fd1b cfe5071a 9a974ad2 49a4aaa8 ca812642 16c68574',
  ),
  hexBytes(
    56,
    '2ed9ffe2 ded67a37 2b181ac5 24996402 c4297062 9db03f5e 8636cbaf 6074b523 d154a7a8 c4472c4c 353ab88c d6fec7da 7780834c c5bd5242',
  ),
  hexBytes(
    56,
    'f063769e 4241e76d 815800e4 933a3a14 4327a30e c40758ad 3723a788 388399f7 b3f5d45b 6351eb8e ddefda7d 5bff4ee9 20d338a8 b89d8b63',
  ),
  hexBytes(
    56,
    '5a0104f1 f55d152c eb68bc13 81824998 91d90ee8 f09b4003 8ccc1e07 cb621fd4 62f781d0 45732a4f 0bda73f0 b2acf943 55424ff0 388d4b9c',
  ),
];

test('constants, package exports, decaf448 re-export identity, and error hierarchy', () => {
  assert.equal(isInitialized(), true);
  assert.equal(DOMAIN_TAG, 'x448decaf-v1');
  assert.equal(SHARED_KEY_LEN, 32);
  assert.equal(SharedKey.LEN, 32);
  assert.equal(SECRET_KEY_LEN, 56);
  assert.equal(PUBLIC_KEY_LEN, 56);
  assert.equal(TWEAK_LEN, 56);
  assert.equal(WIDE_SCALAR_LEN, 112);
  assert.equal(SCALAR_LEN, 56);
  assert.equal(ELEMENT_LEN, 56);

  // Package subpath self-reference resolution (`x448decaf` and `x448decaf/wasm`).
  assert.equal(x448decafPkg.exchange, exchange);
  assert.equal(x448decafPkg.KeyPair, KeyPair);
  assert.equal(x448decafPkg.SharedKey, SharedKey);
  assert.equal(x448decafWasmPkg.X448DECAF_SHARED_KEY_LEN, 32);
  assert.equal(x448decafWasmPkg.isInitialized(), true);

  // Shared decaf448 types and helpers must be identical objects (not duplicate classes).
  assert.equal(SecretKey, decaf448.SecretKey);
  assert.equal(PublicKey, decaf448.PublicKey);
  assert.equal(Tweak, decaf448.Tweak);
  assert.equal(Scalar, decaf448.Scalar);
  assert.equal(Element, decaf448.Element);
  assert.equal(Decaf448Error, decaf448.Decaf448Error);
  assert.equal(zeroize, decaf448.zeroize);
  assert.equal(ctEq, decaf448.ctEq);
  assert.equal(ctIsZero, decaf448.ctIsZero);
  assert.equal(orderPublicKeys, decaf448.orderPublicKeys);
  assert.equal(sortPublicKeys, decaf448.sortPublicKeys);
  assert.equal(encodeHex, decaf448.encodeHex);
  assert.equal(encodeHexLower, decaf448.encodeHexLower);
  assert.equal(encodeHexUpper, decaf448.encodeHexUpper);
  assert.equal(decodeHex, decaf448.decodeHex);
  assert.equal(CUSTOM_INSPECT, decaf448.CUSTOM_INSPECT);

  // Aliases.
  assert.equal(Keypair, KeyPair);
  assert.equal(ErrorCode, X448ErrorCode);
  assert.equal(exchangeKeyPair, exchangeKeypair);
  assert.equal(deriveKeyPair, deriveKeypair);
  assert.equal(deriveKeyPairInto, deriveKeypairInto);

  // ErrorCode extends decaf448 ErrorCode with INVALID_OUTPUT_LENGTH and IDENTITY_SHARED_SECRET.
  for (const [k, v] of Object.entries(decaf448.ErrorCode)) {
    assert.equal(X448ErrorCode[k], v);
  }
  assert.equal(X448ErrorCode.INVALID_OUTPUT_LENGTH, 'INVALID_OUTPUT_LENGTH');
  assert.equal(X448ErrorCode.IDENTITY_SHARED_SECRET, 'IDENTITY_SHARED_SECRET');

  // Error inheritance hierarchy.
  const protoErr = X448DecafError.fromStatus(x448decafWasmPkg.X448DECAF_ERR_IDENTITY_SECRET);
  assert.ok(protoErr instanceof X448DecafError);
  assert.ok(protoErr instanceof Decaf448Error);
  assert.ok(protoErr instanceof Error);
  assert.equal(protoErr.code, ErrorCode.IDENTITY_SHARED_SECRET);

  // No raw DH point API may exist.
  for (const forbidden of [
    'rawDh',
    'raw_dh',
    'sharedPoint',
    'shared_point',
    'scalarMul',
    'dhPoint',
    'dh_point',
  ]) {
    assert.equal(forbidden in x448decafPkg, false);
    assert.equal(forbidden in KeyPair, false);
    assert.equal(forbidden in KeyPair.prototype, false);
    assert.equal(forbidden in SharedKey, false);
    assert.equal(forbidden in SharedKey.prototype, false);
  }

  // Private-token constructors prevent direct unvalidated / raw instantiation.
  assert.throws(() => new SharedKey(), TypeError);
  assert.throws(() => new SharedKey(new Uint8Array(32)), TypeError);
  assert.throws(() => new KeyPair(), TypeError);
  assert.throws(() => new KeyPair(scalarFromU8(1)), TypeError);
});

test('deterministic reference vectors match Zig, C, Rust, Python, and node:crypto SHAKE256', () => {
  const sk2 = SecretKey.fromBytes(scalarFromU8(2));
  const sk3 = SecretKey.fromBytes(scalarFromU8(3));
  const sk5 = SecretKey.fromBytes(scalarFromU8(5));
  const pk2 = PublicKey.fromBytes(RFC9496_B2);
  const pk3 = PublicKey.fromBytes(RFC9496_B3);
  const pk5 = PublicKey.fromBytes(RFC9496_B5);

  assert.equal(sk2.publicKey().equals(pk2), true);
  assert.equal(sk3.publicKey().equals(pk3), true);
  assert.equal(sk5.publicKey().equals(pk5), true);

  // Vector 1: sk_A = 2, sk_B = 3, S = B[6], ctx = "", out_len = 32.
  const expectedV1 = hexBytes(
    32,
    'a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9',
  );
  assert.deepEqual(expectedV1, referenceKdf(RFC9496_B6, RFC9496_B2, RFC9496_B3, 32));

  const v1AB = exchange(sk2, pk3);
  const v1BA = exchange(sk3, pk2, new Uint8Array(0));
  assert.equal(v1AB.equals(v1BA), true);
  assert.deepEqual(v1AB.toBytes(), expectedV1);
  assert.notDeepEqual(v1AB.toBytes(), RFC9496_B6.subarray(0, 32));
  assert.deepEqual(deriveKey(sk2, pk3, 32), expectedV1);
  assert.deepEqual(deriveKey(sk3, pk2, 32, new Uint8Array(0)), expectedV1);

  const into32 = new Uint8Array(32);
  assert.equal(deriveKeyInto(sk2, pk3, into32), into32);
  assert.deepEqual(into32, expectedV1);

  // Vector 2: ctx = "x448decaf-test-context", out_len = 64 vs 32.
  const ctx2 = enc.encode('x448decaf-test-context');
  const expectedV2_64 = hexBytes(
    64,
    '7efccbebd948ff03f808e6d9c54a4003d11637f560c4167085f7d739722a8657' +
      '78c18a849862ccd5b30fae890450449f5f202d4ffb4824343ab5e1f8993fad5e',
  );
  const expectedV2_32 = hexBytes(
    32,
    '18d4f20d0e9c4a1f801c8280f2d5813052dbdee19df7e0aee79d4bac193754f7',
  );
  assert.deepEqual(expectedV2_64, referenceKdf(RFC9496_B6, RFC9496_B2, RFC9496_B3, 64, ctx2));
  assert.deepEqual(expectedV2_32, referenceKdf(RFC9496_B6, RFC9496_B2, RFC9496_B3, 32, ctx2));

  const out64AB = deriveKey(sk2, pk3, 64, ctx2);
  const out64BA = deriveKey(sk3, pk2, 64, ctx2);
  assert.deepEqual(out64AB, expectedV2_64);
  assert.deepEqual(out64BA, expectedV2_64);

  const v2_32 = exchange(sk2, pk3, ctx2);
  assert.deepEqual(v2_32.toBytes(), expectedV2_32);
  assert.notDeepEqual(v2_32.toBytes(), out64AB.subarray(0, 32));

  // Vector 3 (Self-DH): sk = 3, peer_pk = B[3], S = B[9], ctx = "self-dh", out_len = 32.
  const ctxSelf = enc.encode('self-dh');
  const expectedV3 = hexBytes(
    32,
    'b7a985ecdc4ef8d1225c4a949ce6a64c66654e8af0805565707742e4d68e8a3f',
  );
  assert.deepEqual(expectedV3, referenceKdf(RFC9496_B9, RFC9496_B3, RFC9496_B3, 32, ctxSelf));
  assert.deepEqual(exchange(sk3, pk3, ctxSelf).toBytes(), expectedV3);

  // Vector 4 (Multi-block absorb & squeeze > 136B SHAKE256 rate):
  // sk_A = 3, sk_B = 5, S = B[15], 200-byte context, out_len = 150.
  const ctx4 = Uint8Array.from({ length: 200 }, (_, i) => (i * 37 + 11) & 0xff);
  const expectedV4 = hexBytes(
    150,
    '3917542658617210e5454ba3775dbb5e0a1a69564fd739bde046d317dd21448b' +
      'bdd714e2718cc35290ed518c67c4ea5f884bafa47415ccebe8caf9fa1b015795' +
      '2987d6133c285a9c40be1f8fa07de2ba77313eb90449a1e013ddacf77662aefa' +
      '8625a77d67875c1ef151ed263fd565022d95952fd1d2b89c84231b2f8f6d434b' +
      '57f8002482b168893bf842e19502dfa415135e472229',
  );
  assert.deepEqual(expectedV4, referenceKdf(RFC9496_B15, RFC9496_B3, RFC9496_B5, 150, ctx4));
  assert.deepEqual(deriveKey(sk3, pk5, 150, ctx4), expectedV4);
  assert.deepEqual(deriveKey(sk5, pk3, 150, ctx4), expectedV4);

  // Output-length boundaries: 1, 136 (exact rate), 137 (rate + 1), 512 bytes.
  assert.deepEqual(deriveKey(sk2, pk3, 1), new Uint8Array([0x74]));

  const expected136 = hexBytes(
    136,
    '3559f1ed7e6e0c7fcfea0399dee4102cfbabfa19eb4dfb43cec007d44fdbc9dd' +
      'cab6d5c8ac8494961b56ba85aafd55af1508fa3d959fbe97f37c089e6047b592' +
      '2cd83e9a4bc649d65462d45497c6fc8a7819568852c3c114beb03a9c44a02fe2' +
      '326b4ef4d43836eee7c30433a2e642b3b29396009962e08ce6a23e15c4c1f005' +
      'ad8cfcd338ecb279',
  );
  const expected137 = hexBytes(
    137,
    '00c4dc82d039e73996bfdc17629a6d893871243b0f10eaddd5cb8b78f37c765c' +
      '653b372607b73093da61aedf72582424496b89cac2152019a0c51e3d748d8647' +
      'cdc4a7dc883acae0bd23e95f4a3cdbc01e5743fe557e0c9326cecaefb723c5c4a' +
      'f9dcce51a04d957297500564367caeb9b2061da4d9dd82566d5a30a76dd8a2d1' +
      '88bd86f408247857c',
  );
  const out136 = deriveKey(sk2, pk3, 136);
  const out137 = deriveKey(sk2, pk3, 137);
  assert.deepEqual(out136, expected136);
  assert.deepEqual(out137, expected137);
  assert.notDeepEqual(out136, out137.subarray(0, 136));

  const out512AB = deriveKey(sk2, pk3, 512, ctx2);
  const out512BA = deriveKey(sk3, pk2, 512, ctx2);
  assert.equal(out512AB.length, 512);
  assert.deepEqual(out512AB, out512BA);
  assert.deepEqual(out512AB, referenceKdf(RFC9496_B6, RFC9496_B2, RFC9496_B3, 512, ctx2));
});

test('decaf448 interop, Uint8Array & subarray views, deriveKeyInto aliasing, and boundary scalars', () => {
  const seedA = deterministicSeed(43, 19);
  const seedB = deterministicSeed(71, 103);

  const paddedSeedA = new Uint8Array(2 + 112 + 1);
  paddedSeedA[0] = 0xaa;
  paddedSeedA[1] = 0xbb;
  paddedSeedA.set(seedA, 2);
  paddedSeedA[114] = 0xcc;

  const kpA = KeyPair.fromBytesWide(seedA);
  const kpB = KeyPair.fromWideBytes(seedB);
  assert.equal(KeyPair.fromBytesWide(paddedSeedA.subarray(2, 114)).equals(kpA), true);

  const skA = kpA.secretKey();
  const pkA = kpA.publicKey();
  const skB = kpB.secretKey();
  const pkB = kpB.publicKey();

  assert.ok(skA instanceof decaf448.SecretKey);
  assert.ok(pkA instanceof decaf448.PublicKey);
  assert.equal(skA.publicKey().equals(pkA), true);
  assert.equal(skB.publicKey().equals(pkB), true);
  assert.equal(pkA.equals(pkB), false);

  // KeyPair constructors & decaf448.KeyPair interop.
  const skABytes = skA.toBytes();
  const paddedSk = new Uint8Array(3 + 56 + 1);
  paddedSk.set([0x11, 0x22, 0x33], 0);
  paddedSk.set(skABytes, 3);
  paddedSk[59] = 0x44;

  assert.equal(KeyPair.fromSecretKey(skA).equals(kpA), true);
  assert.equal(KeyPair.fromSecretKey(skABytes).equals(kpA), true);
  assert.equal(KeyPair.fromSecretKey(paddedSk.subarray(3, 59)).equals(kpA), true);
  assert.equal(KeyPair.fromBytes(skABytes).equals(kpA), true);
  assert.equal(KeyPair.fromSlice(paddedSk.subarray(3, 59)).equals(kpA), true);
  assert.equal(KeyPair.fromHex(skA.toHex()).equals(kpA), true);

  const dkpA = kpA.toDecaf();
  assert.ok(dkpA instanceof decaf448.KeyPair);
  assert.equal(KeyPair.fromDecaf(dkpA).equals(kpA), true);
  assert.equal(KeyPair.fromDecaf(kpA).equals(kpA), true);

  // Subarray views for sk, peerPk, and context.
  const ctx = enc.encode('p2p-session');
  const pkBBytes = pkB.toBytes();
  const paddedPk = new Uint8Array(1 + 56 + 1);
  paddedPk[0] = 0xee;
  paddedPk.set(pkBBytes, 1);
  paddedPk[57] = 0xff;

  const paddedCtx = new Uint8Array(2 + ctx.length + 2);
  paddedCtx.set([0x58, 0x58], 0);
  paddedCtx.set(ctx, 2);
  paddedCtx.set([0x59, 0x59], 2 + ctx.length);

  const ref = kpA.exchange(pkB, ctx);
  assert.equal(kpB.exchange(pkA, ctx).equals(ref), true);
  assert.equal(exchange(skA, pkB, ctx).equals(ref), true);
  assert.equal(exchange(skB, pkA, ctx).equals(ref), true);
  assert.equal(exchange(skABytes, pkBBytes, ctx).equals(ref), true);
  assert.equal(
    exchange(
      paddedSk.subarray(3, 59),
      paddedPk.subarray(1, 57),
      paddedCtx.subarray(2, 2 + ctx.length),
    ).equals(ref),
    true,
  );
  assert.equal(
    kpA.exchange(paddedPk.subarray(1, 57), paddedCtx.subarray(2, 2 + ctx.length)).equals(ref),
    true,
  );
  assert.equal(exchangeKeypair(dkpA, pkB, ctx).equals(ref), true);
  assert.equal(exchangeKeyPair(kpA, pkB, ctx).equals(ref), true);

  const dkRef = kpA.deriveKey(pkB, 96, ctx);
  assert.equal(dkRef.length, 96);
  assert.deepEqual(kpB.deriveKey(pkA, 96, ctx), dkRef);
  assert.deepEqual(deriveKey(skA, pkB, 96, ctx), dkRef);
  assert.deepEqual(deriveKeypair(dkpA, pkB, 96, ctx), dkRef);
  assert.deepEqual(deriveKeyPair(kpA, pkB, 96, ctx), dkRef);

  const intoBuf = new Uint8Array(96);
  kpA.deriveKeyInto(pkB, intoBuf, ctx);
  assert.deepEqual(intoBuf, dkRef);
  intoBuf.fill(0);
  deriveKeypairInto(dkpA, pkB, intoBuf, ctx);
  assert.deepEqual(intoBuf, dkRef);
  intoBuf.fill(0);
  deriveKeyPairInto(kpA, pkB, intoBuf, ctx);
  assert.deepEqual(intoBuf, dkRef);

  // Overlapping JS subarray aliasing in `deriveKeyInto`: `out` overwrites [sk | peerPk | context].
  const sharedSlab = new Uint8Array(4 + 56 + 56 + ctx.length + 4).fill(0x77);
  sharedSlab.set(skABytes, 4);
  sharedSlab.set(pkBBytes, 60);
  sharedSlab.set(ctx, 116);
  const outSlice = sharedSlab.subarray(4, 4 + 96);
  deriveKeyInto(
    sharedSlab.subarray(4, 60),
    sharedSlab.subarray(60, 116),
    outSlice,
    sharedSlab.subarray(116, 116 + ctx.length),
  );
  assert.deepEqual(outSlice, dkRef);
  assert.deepEqual(sharedSlab.subarray(0, 4), new Uint8Array(4).fill(0x77));

  // Boundary scalars: (l - 1) and (l - 2), plus context & length domain separation.
  const kpLm1 = KeyPair.fromSecretKey(bigIntToBytesLE(GROUP_ORDER_L - 1n));
  const kpLm2 = KeyPair.fromSecretKey(bigIntToBytesLE(GROUP_ORDER_L - 2n));
  const bndCtx = enc.encode('boundary');
  assert.equal(
    kpLm1.exchange(kpLm2.publicKey(), bndCtx).equals(kpLm2.exchange(kpLm1.publicKey(), bndCtx)),
    true,
  );

  const contexts = [
    new Uint8Array(0),
    new Uint8Array([0]),
    new Uint8Array(8),
    enc.encode('ctx-a'),
    enc.encode('ctx-b'),
  ];
  const derived = contexts.map((c) => kpA.exchange(pkB, c));
  for (let i = 0; i < derived.length; i++) {
    for (let j = i + 1; j < derived.length; j++) {
      assert.equal(derived[i].equals(derived[j]), false);
    }
  }
});

test('homomorphic additive tweaking interoperates with ECDH (single, double, zero, wrap, cancellation)', () => {
  const expectedV1 = hexBytes(
    32,
    'a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9',
  );
  const sk1 = SecretKey.fromBytes(scalarFromU8(1));
  const pk1 = PublicKey.fromBytes(RFC9496_B1);
  const sk3 = SecretKey.fromBytes(scalarFromU8(3));
  const pk3 = PublicKey.fromBytes(RFC9496_B3);
  const tOne = Tweak.fromBytes(scalarFromU8(1));

  assert.deepEqual(exchange(sk1.tweakAdd(tOne), pk3).toBytes(), expectedV1);
  assert.deepEqual(exchange(sk3, pk1.tweakAdd(tOne)).toBytes(), expectedV1);

  const kpA = KeyPair.fromBytesWide(deterministicSeed(31, 17));
  const kpB = KeyPair.fromBytesWide(deterministicSeed(67, 211));
  const t1Bytes = deterministicScalarBytes(47, 5, 0x2d);
  const t2Bytes = deterministicScalarBytes(83, 13, 0x3a);
  const t1 = Tweak.fromBytes(t1Bytes);
  const t2 = Tweak.fromBytes(t2Bytes);

  const kpATw = kpA.tweakAdd(t1);
  const kpBTw = kpB.tweakAdd(t2);
  assert.equal(kpATw.secretKey().equals(kpA.secretKey().tweakAdd(t1)), true);
  assert.equal(kpATw.publicKey().equals(kpA.publicKey().tweakAdd(t1)), true);

  // Uint8Array and subarray tweak inputs match Tweak instance.
  const paddedT1 = new Uint8Array(1 + 56 + 1);
  paddedT1[0] = 0x99;
  paddedT1.set(t1Bytes, 1);
  paddedT1[57] = 0x88;
  assert.equal(kpA.tweakAdd(t1Bytes).equals(kpATw), true);
  assert.equal(kpA.tweakAdd(paddedT1.subarray(1, 57)).equals(kpATw), true);

  const ctxTw = enc.encode('tweaked-ecdh');
  const sAlice = kpATw.exchange(kpB.publicKey(), ctxTw);
  const sBob = exchange(kpB.secretKey(), kpA.publicKey().tweakAdd(t1), ctxTw);
  assert.equal(sAlice.equals(sBob), true);

  // Double-sided tweaking.
  const ctxBoth = enc.encode('both-tweaked');
  assert.equal(
    kpATw.exchange(kpBTw.publicKey(), ctxBoth).equals(kpBTw.exchange(kpATw.publicKey(), ctxBoth)),
    true,
  );

  // Zero tweak is identity.
  assert.equal(kpA.tweakAdd(Tweak.zero()).equals(kpA), true);
  assert.equal(kpA.tweakAdd(new Uint8Array(56)).equals(kpA), true);

  // Wrap-around modulo l: (l - 1) + 2 == 1 -> B[1].
  const kpLm1 = KeyPair.fromSecretKey(bigIntToBytesLE(GROUP_ORDER_L - 1n));
  const kpWrapped = kpLm1.tweakAdd(scalarFromU8(2));
  assert.equal(kpWrapped.secretKey().equals(sk1), true);
  assert.equal(kpWrapped.publicKey().equals(pk1), true);
  const wrapCtx = enc.encode('wrap');
  assert.equal(kpWrapped.exchange(pk3, wrapCtx).equals(exchange(sk3, pk1, wrapCtx)), true);

  // Tweak cancellation (-sk mod l) throws Decaf448Error(INVALID_SECRET_KEY).
  const cancelTweak = Tweak.fromScalar(kpA.secretKey().toScalar().neg());
  expectDecafOnlyError(() => kpA.tweakAdd(cancelTweak), ErrorCode.INVALID_SECRET_KEY);
  expectDecafOnlyError(() => kpA.tweakAdd(cancelTweak.toBytes()), ErrorCode.INVALID_SECRET_KEY);

  // Non-canonical or wrong-length tweaks throw Decaf448Error(INVALID_TWEAK / INVALID_LENGTH).
  for (const badTweak56 of [bigIntToBytesLE(GROUP_ORDER_L), new Uint8Array(56).fill(0xff)]) {
    expectDecafOnlyError(() => kpA.tweakAdd(badTweak56), ErrorCode.INVALID_TWEAK);
  }
  for (const badTweakLen of [new Uint8Array(55), new Uint8Array(57)]) {
    expectDecafOnlyError(() => kpA.tweakAdd(badTweakLen), ErrorCode.INVALID_LENGTH);
  }
});

test('invalid keys, RFC 9496 B.2 encodings, invalid lengths, and deriveKeyInto error atomicity', () => {
  const validSk = SecretKey.fromBytes(scalarFromU8(2));
  const validPk = PublicKey.fromBytes(RFC9496_B3);
  const validKp = KeyPair.fromSecretKey(validSk);
  const sentinel = new Uint8Array(32).fill(0xe7);

  // Wrong secret key byte lengths -> Decaf448Error(INVALID_LENGTH).
  for (const badLenSk of [new Uint8Array(0), new Uint8Array(55), new Uint8Array(57)]) {
    expectDecafOnlyError(() => exchange(badLenSk, validPk), ErrorCode.INVALID_LENGTH);
    expectDecafOnlyError(() => deriveKey(badLenSk, validPk, 32), ErrorCode.INVALID_LENGTH);
    expectDecafOnlyError(() => KeyPair.fromSecretKey(badLenSk), ErrorCode.INVALID_LENGTH);
    const out = sentinel.slice();
    expectDecafOnlyError(() => deriveKeyInto(badLenSk, validPk, out), ErrorCode.INVALID_LENGTH);
    assert.deepEqual(out, sentinel);
  }

  // Invalid 56-byte secret keys -> Decaf448Error(INVALID_SECRET_KEY).
  const invalidSks56 = [
    new Uint8Array(56),
    bigIntToBytesLE(GROUP_ORDER_L),
    bigIntToBytesLE(GROUP_ORDER_L + 1n),
    bigIntToBytesLE(1n << 446n),
    new Uint8Array(56).fill(0xff),
  ];
  for (const badSk of invalidSks56) {
    expectDecafOnlyError(() => exchange(badSk, validPk), ErrorCode.INVALID_SECRET_KEY);
    expectDecafOnlyError(() => deriveKey(badSk, validPk, 32), ErrorCode.INVALID_SECRET_KEY);
    expectDecafOnlyError(() => KeyPair.fromSecretKey(badSk), ErrorCode.INVALID_SECRET_KEY);
    expectDecafOnlyError(() => KeyPair.fromBytes(badSk), ErrorCode.INVALID_SECRET_KEY);
    const out = sentinel.slice();
    expectDecafOnlyError(
      () => deriveKeyInto(badSk, validPk, out),
      ErrorCode.INVALID_SECRET_KEY,
    );
    assert.deepEqual(out, sentinel);
  }

  // Invalid wide seeds -> Decaf448Error(INVALID_LENGTH / INVALID_SECRET_KEY).
  for (const badLenSeed of [new Uint8Array(0), new Uint8Array(56), new Uint8Array(111), new Uint8Array(113)]) {
    expectDecafOnlyError(() => KeyPair.fromBytesWide(badLenSeed), ErrorCode.INVALID_LENGTH);
  }
  const lSeed = new Uint8Array(112);
  lSeed.set(bigIntToBytesLE(GROUP_ORDER_L), 0);
  for (const zeroModLSeed of [new Uint8Array(112), lSeed]) {
    expectDecafOnlyError(() => KeyPair.fromBytesWide(zeroModLSeed), ErrorCode.INVALID_SECRET_KEY);
  }

  // Invalid hex -> Decaf448Error(INVALID_HEX).
  expectDecafOnlyError(() => KeyPair.fromHex('zz'.repeat(56)), ErrorCode.INVALID_HEX);
  expectDecafOnlyError(() => KeyPair.fromHex('01'), ErrorCode.INVALID_HEX);

  // Wrong public key byte lengths -> Decaf448Error(INVALID_LENGTH).
  for (const badLenPk of [new Uint8Array(0), new Uint8Array(55), new Uint8Array(57)]) {
    expectDecafOnlyError(() => exchange(validSk, badLenPk), ErrorCode.INVALID_LENGTH);
    expectDecafOnlyError(() => deriveKey(validSk, badLenPk, 32), ErrorCode.INVALID_LENGTH);
    expectDecafOnlyError(() => validKp.exchange(badLenPk), ErrorCode.INVALID_LENGTH);
    expectDecafOnlyError(() => validKp.deriveKey(badLenPk, 32), ErrorCode.INVALID_LENGTH);
    const out = sentinel.slice();
    expectDecafOnlyError(() => validKp.deriveKeyInto(badLenPk, out), ErrorCode.INVALID_LENGTH);
    assert.deepEqual(out, sentinel);
  }

  // Invalid 56-byte public keys (identity, p, 0xFF..FF, all 21 RFC 9496 B.2 vectors)
  // -> Decaf448Error(INVALID_PUBLIC_KEY).
  const invalidPks56 = [
    new Uint8Array(56),
    bigIntToBytesLE(FIELD_PRIME_P),
    new Uint8Array(56).fill(0xff),
    ...RFC9496_B2_INVALID,
  ];
  for (const badPk of invalidPks56) {
    expectDecafOnlyError(() => exchange(validSk, badPk), ErrorCode.INVALID_PUBLIC_KEY);
    expectDecafOnlyError(() => deriveKey(validSk, badPk, 32), ErrorCode.INVALID_PUBLIC_KEY);
    expectDecafOnlyError(() => validKp.exchange(badPk), ErrorCode.INVALID_PUBLIC_KEY);
    expectDecafOnlyError(() => validKp.deriveKey(badPk, 32), ErrorCode.INVALID_PUBLIC_KEY);
    const out = sentinel.slice();
    expectDecafOnlyError(() => deriveKeyInto(validSk, badPk, out), ErrorCode.INVALID_PUBLIC_KEY);
    assert.deepEqual(out, sentinel);
  }

  // Invalid output lengths (0, negative) -> X448DecafError(INVALID_OUTPUT_LENGTH).
  for (const badLen of [0, -1, -100, -(10 ** 20)]) {
    expectX448Error(() => deriveKey(validSk, validPk, badLen), ErrorCode.INVALID_OUTPUT_LENGTH);
    expectX448Error(() => validKp.deriveKey(validPk, badLen), ErrorCode.INVALID_OUTPUT_LENGTH);
  }
  expectX448Error(
    () => deriveKeyInto(validSk, validPk, new Uint8Array(0)),
    ErrorCode.INVALID_OUTPUT_LENGTH,
  );
  expectX448Error(
    () => validKp.deriveKeyInto(validPk, new Uint8Array(0)),
    ErrorCode.INVALID_OUTPUT_LENGTH,
  );

  // Excessive output lengths throw RangeError.
  assert.throws(() => deriveKey(validSk, validPk, 2 ** 50), RangeError);
  assert.throws(() => validKp.deriveKey(validPk, Number.MAX_SAFE_INTEGER), RangeError);
});

test('type confusion and swapped key classes throw TypeError', () => {
  const sk = SecretKey.fromBytes(scalarFromU8(2));
  const pk = PublicKey.fromBytes(RFC9496_B3);
  const kp = KeyPair.fromSecretKey(sk);
  const tw = Tweak.fromBytes(scalarFromU8(1));
  const sc = Scalar.one();
  const el = Element.generator();
  const shared = exchange(sk, pk);
  const out = new Uint8Array(32).fill(0x55);

  // Swapped decaf448 key classes must be explicitly rejected with TypeError.
  assert.throws(() => exchange(pk, pk), TypeError);
  assert.throws(() => exchange(sk, sk), TypeError);
  assert.throws(() => deriveKey(pk, pk, 32), TypeError);
  assert.throws(() => deriveKey(sk, sk, 32), TypeError);
  assert.throws(() => deriveKeyInto(pk, pk, out), TypeError);
  assert.throws(() => deriveKeyInto(sk, sk, out), TypeError);
  assert.deepEqual(out, new Uint8Array(32).fill(0x55));

  assert.throws(() => KeyPair.fromSecretKey(pk), TypeError);
  assert.throws(() => kp.exchange(sk), TypeError);
  assert.throws(() => kp.deriveKey(sk, 32), TypeError);
  assert.throws(() => kp.deriveKeyInto(sk, out), TypeError);
  assert.throws(() => kp.tweakAdd(sk), TypeError);
  assert.throws(() => kp.tweakAdd(pk), TypeError);

  for (const wrong of [tw, sc, el, shared, kp, 'not-bytes', 123, null, undefined, [1, 2, 3]]) {
    assert.throws(() => exchange(wrong, pk), TypeError);
    assert.throws(() => exchange(sk, wrong), TypeError);
    assert.throws(() => KeyPair.fromSecretKey(wrong), TypeError);
    assert.throws(() => KeyPair.fromBytesWide(wrong), TypeError);
    assert.throws(() => KeyPair.fromBytes(wrong), TypeError);
  }

  for (const wrongKp of [sk, pk, tw, shared, new Uint8Array(56), 'kp', null]) {
    assert.throws(() => KeyPair.fromDecaf(wrongKp), TypeError);
    assert.throws(() => exchangeKeypair(wrongKp, pk), TypeError);
    assert.throws(() => deriveKeypair(wrongKp, pk, 32), TypeError);
    assert.throws(() => deriveKeypairInto(wrongKp, pk, out), TypeError);
  }

  for (const wrongCtx of ['str-context', 42, null, pk, sk, [1, 2]]) {
    assert.throws(() => exchange(sk, pk, wrongCtx), TypeError);
    assert.throws(() => deriveKey(sk, pk, 32, wrongCtx), TypeError);
    assert.throws(() => deriveKeyInto(sk, pk, out, wrongCtx), TypeError);
    assert.throws(() => kp.exchange(pk, wrongCtx), TypeError);
    assert.throws(() => kp.deriveKey(pk, 32, wrongCtx), TypeError);
  }

  for (const wrongLen of ['32', 32.5, NaN, Infinity, -Infinity, null, undefined, 32n]) {
    assert.throws(() => deriveKey(sk, pk, wrongLen), TypeError);
    assert.throws(() => kp.deriveKey(pk, wrongLen), TypeError);
  }

  for (const wrongOut of [null, undefined, 'out', 32, [0, 0], new ArrayBuffer(32)]) {
    assert.throws(() => deriveKeyInto(sk, pk, wrongOut), TypeError);
    assert.throws(() => kp.deriveKeyInto(pk, wrongOut), TypeError);
  }
});

test('SharedKey and KeyPair redaction, constant-time equality, zeroize(), and [Symbol.dispose]()', () => {
  const kpA = KeyPair.fromSecretKey(deterministicScalarBytes(41, 17, 0x25));
  const kpB = KeyPair.fromSecretKey(deterministicScalarBytes(73, 19, 0x1e));
  const ctxHygiene = enc.encode('hygiene');

  const shared1 = kpA.exchange(kpB.publicKey(), ctxHygiene);
  const shared2 = kpB.exchange(kpA.publicKey(), ctxHygiene);
  const sharedOther = kpA.exchange(kpB.publicKey(), enc.encode('other'));

  assert.equal(shared1.isZero(), false);
  assert.equal(shared1.equals(shared2), true);
  assert.equal(shared1.equals(sharedOther), false);
  assert.equal(shared1.equals(shared1.toBytes()), false);
  assert.equal(shared1.equals('not-a-key'), false);

  const clonedShared = shared1.clone();
  assert.equal(clonedShared.equals(shared1), true);

  // Defensive copy from toBytes().
  const rawCopy = shared1.toBytes();
  const hexLower = shared1.toHex();
  const hexUpper = shared1.toUpperHex();
  assert.equal(hexLower.length, 64);
  assert.equal(hexLower.toUpperCase(), hexUpper);
  assert.deepEqual(decodeHex(hexLower, 32), rawCopy);
  rawCopy.fill(0);
  assert.equal(shared1.isZero(), false);

  // Redaction in toString() and util.inspect().
  assert.equal(shared1.toString(), 'SharedKey([REDACTED])');
  assert.equal(util.inspect(shared1), 'SharedKey([REDACTED])');
  assert.equal(util.inspect(shared1).includes(hexLower), false);

  // SharedKey.zeroize() wipes in place and marks zeroized.
  shared1.zeroize();
  assert.equal(shared1.isZero(), true);
  assert.equal(shared1.toString(), 'SharedKey([ZEROIZED])');
  assert.equal(util.inspect(shared1), 'SharedKey([ZEROIZED])');
  assert.equal(shared1.equals(shared1), false);
  assert.equal(shared1.equals(shared2), false);
  assert.equal(shared2.equals(shared1), false);
  expectX448Error(() => shared1.toBytes());
  expectX448Error(() => shared1.toHex());
  expectX448Error(() => shared1.toUpperHex());
  expectX448Error(() => shared1.clone());
  shared1.zeroize(); // idempotent

  // Clone remained independent of zeroize() on original.
  assert.equal(clonedShared.equals(shared2), true);

  // Explicit resource disposal via [Symbol.dispose] (`using`).
  let disposedShared;
  let disposedKp;
  {
    using scopedKp = kpA.clone();
    using scopedShared = scopedKp.exchange(kpB.publicKey(), enc.encode('dispose'));
    assert.equal(scopedShared.isZero(), false);
    disposedShared = scopedShared;
    disposedKp = scopedKp;
  }
  assert.equal(disposedShared.isZero(), true);
  assert.equal(disposedShared.toString(), 'SharedKey([ZEROIZED])');
  assert.ok(util.inspect(disposedKp).includes('[ZEROIZED]'));

  // KeyPair redaction, equality, and zeroize() behavior.
  const skHex = kpA.secretKey().toHex();
  assert.ok(kpA.toString().includes('SecretKey([REDACTED])'));
  assert.equal(kpA.toString().includes(skHex), false);
  assert.equal(util.inspect(kpA).includes(skHex), false);
  assert.equal(kpA.equals(kpA.clone()), true);
  assert.equal(kpA.equals(kpB), false);
  assert.equal(kpA.equals('not-a-keypair'), false);

  const pkB = kpB.publicKey();
  const tweak = Tweak.fromBytes(scalarFromU8(1));
  const untouchedOut = new Uint8Array(32).fill(0xab);
  kpA.zeroize();
  assert.ok(kpA.toString().includes('SecretKey([ZEROIZED])'));
  assert.equal(kpA.equals(kpA), false);
  assert.equal(kpA.equals(kpB), false);
  expectDecafOnlyError(() => kpA.secretKey(), ErrorCode.INVALID_SECRET_KEY);
  expectDecafOnlyError(() => kpA.toDecaf(), ErrorCode.INVALID_SECRET_KEY);
  expectDecafOnlyError(() => kpA.clone(), ErrorCode.INVALID_SECRET_KEY);
  expectDecafOnlyError(() => KeyPair.fromDecaf(kpA), ErrorCode.INVALID_SECRET_KEY);
  expectDecafOnlyError(() => kpA.exchange(pkB), ErrorCode.INVALID_SECRET_KEY);
  expectDecafOnlyError(() => kpA.deriveKey(pkB, 32), ErrorCode.INVALID_SECRET_KEY);
  expectDecafOnlyError(
    () => kpA.deriveKeyInto(pkB, untouchedOut),
    ErrorCode.INVALID_SECRET_KEY,
  );
  assert.deepEqual(untouchedOut, new Uint8Array(32).fill(0xab));
  expectDecafOnlyError(() => kpA.tweakAdd(tweak), ErrorCode.INVALID_SECRET_KEY);
  kpA.zeroize(); // idempotent

  // Zeroized decaf448.SecretKey / decaf448.KeyPair passed into x448decaf throws Decaf448Error(INVALID_SECRET_KEY).
  const skTmp = SecretKey.fromBytes(scalarFromU8(7));
  skTmp.zeroize();
  expectDecafOnlyError(() => exchange(skTmp, pkB), ErrorCode.INVALID_SECRET_KEY);
  expectDecafOnlyError(() => deriveKey(skTmp, pkB, 32), ErrorCode.INVALID_SECRET_KEY);
  expectDecafOnlyError(() => deriveKeyInto(skTmp, pkB, untouchedOut), ErrorCode.INVALID_SECRET_KEY);
  expectDecafOnlyError(() => KeyPair.fromSecretKey(skTmp), ErrorCode.INVALID_SECRET_KEY);

  const dkpTmp = decaf448.KeyPair.fromBytes(scalarFromU8(9));
  dkpTmp.zeroize();
  expectDecafOnlyError(() => KeyPair.fromDecaf(dkpTmp), ErrorCode.INVALID_SECRET_KEY);
  expectDecafOnlyError(() => exchangeKeypair(dkpTmp, pkB), ErrorCode.INVALID_SECRET_KEY);
  expectDecafOnlyError(() => deriveKeypair(dkpTmp, pkB, 32), ErrorCode.INVALID_SECRET_KEY);
});
