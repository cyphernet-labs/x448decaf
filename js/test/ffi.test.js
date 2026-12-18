import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { decodeHex } from 'decaf448';
import { ensureWasmBuilt } from '../scripts/build-wasm.js';
import {
  DECAF448_PUBKEY_LEN,
  DECAF448_SCALAR_LEN,
  LAYOUTS,
  NULL_PTR,
  REQUIRED_EXPORTS,
  X448DECAF_ERR_IDENTITY_SECRET,
  X448DECAF_ERR_INVALID_OUTPUT_LEN,
  X448DECAF_ERR_INVALID_PUBLIC_KEY,
  X448DECAF_ERR_INVALID_SECRET_KEY,
  X448DECAF_ERR_NULL_PTR,
  X448DECAF_OK,
  X448DECAF_SHARED_KEY_LEN,
  createWasmRuntime,
  raw,
  withScratch,
} from '../src/_wasm.js';

const SCALAR_L = decodeHex(
  'f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c' +
    'ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f',
  56,
);

const RFC9496_B3 = decodeHex(
  'a0c09bf2ba7208fda0f4bfe3d0f5b29a543012306d43831b5adc6fe7' +
    'f8596fa308763db15468323b11cf6e4aeb8c18fe44678f44545a69bc',
  56,
);

const RFC9496_B5 = decodeHex(
  '1c5bbecf4741dfaae79db72dface00eaaac502c2060934b6eaaeca6a' +
    '20bd3da9e0be8777f7d02033d1b15884232281a41fc7f80eed04af5e',
  56,
);

function scalarFromU8(v) {
  const out = new Uint8Array(56);
  out[0] = v;
  return out;
}

test('wasm module has zero imports and exports strictly memory + 3 x448decaf_* functions', () => {
  const wasmPath = ensureWasmBuilt({ distOut: false });
  const mod = new WebAssembly.Module(fs.readFileSync(wasmPath));
  assert.deepEqual(WebAssembly.Module.imports(mod), []);

  const exportNames = new Set(WebAssembly.Module.exports(mod).map((e) => e.name));
  assert.ok(exportNames.has('memory'));
  assert.equal(REQUIRED_EXPORTS.length, 3);
  for (const sym of REQUIRED_EXPORTS) {
    assert.ok(exportNames.has(sym), `missing export ${sym}`);
  }
  for (const name of exportNames) {
    assert.equal(
      name.startsWith('decaf448_'),
      false,
      `unexpected leaked decaf448 C symbol: ${name}`,
    );
  }

  const customRuntime = createWasmRuntime({
    name: 'x448decaf',
    requiredExports: REQUIRED_EXPORTS,
    zeroizeSymbol: 'x448decaf_zeroize',
  });
  assert.equal(customRuntime.isInitialized(), false);
  assert.throws(() => customRuntime.ensureInitialized(), /not initialized/);
  customRuntime.initSync(mod);
  assert.equal(customRuntime.isInitialized(), true);
});

test('C ABI struct layouts, null pointer guards, zero output length, error atomicity, and ScratchArena zeroization', () => {
  assert.equal(DECAF448_SCALAR_LEN, 56);
  assert.equal(DECAF448_PUBKEY_LEN, 56);
  assert.equal(X448DECAF_SHARED_KEY_LEN, 32);

  assert.equal(X448DECAF_OK, 0);
  assert.equal(X448DECAF_ERR_NULL_PTR, -1);
  assert.equal(X448DECAF_ERR_INVALID_SECRET_KEY, -2);
  assert.equal(X448DECAF_ERR_INVALID_PUBLIC_KEY, -3);
  assert.equal(X448DECAF_ERR_INVALID_OUTPUT_LEN, -4);
  assert.equal(X448DECAF_ERR_IDENTITY_SECRET, -5);

  assert.equal(LAYOUTS.decaf448_seckey_t.size, 56);
  assert.equal(LAYOUTS.decaf448_pubkey_t.size, 56);
  assert.equal(LAYOUTS.x448decaf_shared_key_t.size, 32);

  let leakedPtr = 0;
  assert.throws(() => {
    withScratch((arena, exp) => {
      const sk = arena.writeStructBytes(LAYOUTS.decaf448_seckey_t, scalarFromU8(2));
      const pk = arena.writeStructBytes(LAYOUTS.decaf448_pubkey_t, RFC9496_B3);
      const badSk = arena.writeStructBytes(LAYOUTS.decaf448_seckey_t, new Uint8Array(56));
      const badPk = arena.writeStructBytes(LAYOUTS.decaf448_pubkey_t, new Uint8Array(56));
      const ctx = arena.writeBytes(new TextEncoder().encode('ctx'), 1);

      const sentinel32 = new Uint8Array(32).fill(0xa5);
      const sentinel48 = new Uint8Array(48).fill(0x5a);
      const outEx = arena.writeBytes(sentinel32);
      const outDk = arena.writeBytes(sentinel48);

      // x448decaf_exchange null pointer guards.
      assert.equal(exp.x448decaf_exchange(NULL_PTR, sk, pk, ctx, 3), X448DECAF_ERR_NULL_PTR);
      assert.equal(exp.x448decaf_exchange(NULL_PTR, sk, pk, NULL_PTR, 0), X448DECAF_ERR_NULL_PTR);
      assert.equal(exp.x448decaf_exchange(outEx, NULL_PTR, pk, ctx, 3), X448DECAF_ERR_NULL_PTR);
      assert.deepEqual(arena.readBytes(outEx, 32), sentinel32);
      assert.equal(exp.x448decaf_exchange(outEx, sk, NULL_PTR, ctx, 3), X448DECAF_ERR_NULL_PTR);
      assert.deepEqual(arena.readBytes(outEx, 32), sentinel32);
      assert.equal(exp.x448decaf_exchange(outEx, sk, pk, NULL_PTR, 1), X448DECAF_ERR_NULL_PTR);
      assert.deepEqual(arena.readBytes(outEx, 32), sentinel32);

      // x448decaf_derive_key null pointer guards & zero output length.
      assert.equal(
        exp.x448decaf_derive_key(NULL_PTR, 32, sk, pk, ctx, 3),
        X448DECAF_ERR_NULL_PTR,
      );
      assert.equal(
        exp.x448decaf_derive_key(NULL_PTR, 0, sk, pk, NULL_PTR, 0),
        X448DECAF_ERR_NULL_PTR,
      );
      assert.equal(
        exp.x448decaf_derive_key(outDk, 32, NULL_PTR, pk, ctx, 3),
        X448DECAF_ERR_NULL_PTR,
      );
      assert.deepEqual(arena.readBytes(outDk, 48), sentinel48);
      assert.equal(
        exp.x448decaf_derive_key(outDk, 32, sk, NULL_PTR, ctx, 3),
        X448DECAF_ERR_NULL_PTR,
      );
      assert.deepEqual(arena.readBytes(outDk, 48), sentinel48);
      assert.equal(
        exp.x448decaf_derive_key(outDk, 32, sk, pk, NULL_PTR, 1),
        X448DECAF_ERR_NULL_PTR,
      );
      assert.deepEqual(arena.readBytes(outDk, 48), sentinel48);
      assert.equal(
        exp.x448decaf_derive_key(outDk, 0, sk, pk, NULL_PTR, 5),
        X448DECAF_ERR_NULL_PTR,
      );
      assert.deepEqual(arena.readBytes(outDk, 48), sentinel48);

      assert.equal(
        exp.x448decaf_derive_key(outDk, 0, sk, pk, NULL_PTR, 0),
        X448DECAF_ERR_INVALID_OUTPUT_LEN,
      );
      assert.deepEqual(arena.readBytes(outDk, 48), sentinel48);
      assert.equal(
        exp.x448decaf_derive_key(outDk, 0, badSk, badPk, ctx, 3),
        X448DECAF_ERR_INVALID_OUTPUT_LEN,
      );
      assert.deepEqual(arena.readBytes(outDk, 48), sentinel48);

      // Invalid keys leave output untouched.
      assert.equal(
        exp.x448decaf_exchange(outEx, badSk, pk, ctx, 3),
        X448DECAF_ERR_INVALID_SECRET_KEY,
      );
      assert.deepEqual(arena.readBytes(outEx, 32), sentinel32);
      assert.equal(
        exp.x448decaf_exchange(outEx, sk, badPk, ctx, 3),
        X448DECAF_ERR_INVALID_PUBLIC_KEY,
      );
      assert.deepEqual(arena.readBytes(outEx, 32), sentinel32);

      // Empty context equivalence: (NULL, 0) === (non-null, 0).
      const outNullCtx = arena.allocStruct(LAYOUTS.x448decaf_shared_key_t);
      const outPtrCtx = arena.allocStruct(LAYOUTS.x448decaf_shared_key_t);
      assert.equal(exp.x448decaf_exchange(outNullCtx, sk, pk, NULL_PTR, 0), X448DECAF_OK);
      assert.equal(exp.x448decaf_exchange(outPtrCtx, sk, pk, ctx, 0), X448DECAF_OK);
      assert.deepEqual(arena.readBytes(outNullCtx, 32), arena.readBytes(outPtrCtx, 32));

      // x448decaf_zeroize null/zero guards and interior slice wipe.
      exp.x448decaf_zeroize(NULL_PTR, 0);
      exp.x448decaf_zeroize(NULL_PTR, 64);
      const zBuf = arena.writeBytes(new Uint8Array(64).fill(0xcc));
      exp.x448decaf_zeroize(zBuf, 0);
      assert.deepEqual(arena.readBytes(zBuf, 64), new Uint8Array(64).fill(0xcc));
      exp.x448decaf_zeroize(zBuf + 8, 32);
      assert.deepEqual(arena.readBytes(zBuf, 8), new Uint8Array(8).fill(0xcc));
      assert.deepEqual(arena.readBytes(zBuf + 8, 32), new Uint8Array(32));
      assert.deepEqual(arena.readBytes(zBuf + 40, 24), new Uint8Array(24).fill(0xcc));

      leakedPtr = arena.writeBytes(new Uint8Array(56).fill(0xa5));
      throw new Error('unwind-test');
    });
  }, /unwind-test/);

  const postWipe = new Uint8Array(raw.memory.buffer, leakedPtr, 56);
  assert.deepEqual(postWipe, new Uint8Array(56));
});

test('C ABI in-place pointer aliasing across sk, peer_pk, multi-block context, and odd offsets', () => {
  const skBytes = scalarFromU8(3);
  const pkBytes = RFC9496_B5;
  const ctxLong = Uint8Array.from({ length: 201 }, (_, i) => (i * 41 + 7) & 0xff);

  withScratch((arena, exp) => {
    const skRef = arena.writeStructBytes(LAYOUTS.decaf448_seckey_t, skBytes);
    const pkRef = arena.writeStructBytes(LAYOUTS.decaf448_pubkey_t, pkBytes);
    const ctxRef = arena.writeBytes(ctxLong, 1);

    const refExPtr = arena.allocStruct(LAYOUTS.x448decaf_shared_key_t);
    assert.equal(exp.x448decaf_exchange(refExPtr, skRef, pkRef, ctxRef, ctxLong.length), X448DECAF_OK);
    const refEx = arena.readBytes(refExPtr, 32);

    const ref333Ptr = arena.alloc(333, 8);
    assert.equal(
      exp.x448decaf_derive_key(ref333Ptr, 333, skRef, pkRef, ctxRef, ctxLong.length),
      X448DECAF_OK,
    );
    const ref333 = arena.readBytes(ref333Ptr, 333);

    const regionLen = 16 + 333 + 16;
    const region = arena.alloc(regionLen, 8);

    for (const oddOff of [1, 3, 5, 7]) {
      const skOff = oddOff;
      const pkOff = skOff + 56;
      const ctxOff = pkOff + 56;

      // 1. x448decaf_exchange: `out` aliases `sk` at odd offset.
      const view = arena.view(region, regionLen);
      view.fill(0xc5);
      view.set(skBytes, skOff);
      view.set(pkBytes, pkOff);
      view.set(ctxLong, ctxOff);

      assert.equal(
        exp.x448decaf_exchange(
          region + skOff,
          region + skOff,
          region + pkOff,
          region + ctxOff,
          ctxLong.length,
        ),
        X448DECAF_OK,
      );
      assert.deepEqual(arena.readBytes(region + skOff, 32), refEx);
      assert.equal(arena.view(region, regionLen)[0], 0xc5);
      assert.equal(arena.view(region, regionLen)[regionLen - 1], 0xc5);

      // 2. x448decaf_exchange: `out` aliases `peer_pk` and `context`.
      arena.view(region, regionLen).fill(0xd6);
      arena.view(region, regionLen).set(skBytes, skOff);
      arena.view(region, regionLen).set(pkBytes, pkOff);
      arena.view(region, regionLen).set(ctxLong, ctxOff);
      assert.equal(
        exp.x448decaf_exchange(
          region + pkOff,
          region + skOff,
          region + pkOff,
          region + ctxOff,
          ctxLong.length,
        ),
        X448DECAF_OK,
      );
      assert.deepEqual(arena.readBytes(region + pkOff, 32), refEx);

      // 3. x448decaf_derive_key: `out` (333B) overwrites [sk | peer_pk | context] simultaneously.
      arena.view(region, regionLen).fill(0xc5);
      arena.view(region, regionLen).set(skBytes, skOff);
      arena.view(region, regionLen).set(pkBytes, pkOff);
      arena.view(region, regionLen).set(ctxLong, ctxOff);
      assert.equal(
        exp.x448decaf_derive_key(
          region + skOff,
          333,
          region + skOff,
          region + pkOff,
          region + ctxOff,
          ctxLong.length,
        ),
        X448DECAF_OK,
      );
      assert.deepEqual(arena.readBytes(region + skOff, 333), ref333);
      assert.equal(arena.view(region, regionLen)[0], 0xc5);
      assert.equal(arena.view(region, regionLen)[regionLen - 1], 0xc5);

      // 4. Error path with aliased buffers leaves every byte untouched.
      arena.view(region, regionLen).fill(0x69);
      arena.view(region, regionLen).set(SCALAR_L, skOff);
      arena.view(region, regionLen).set(pkBytes, pkOff);
      arena.view(region, regionLen).set(ctxLong, ctxOff);
      const snapshot = arena.readBytes(region, regionLen);

      assert.equal(
        exp.x448decaf_derive_key(
          region + skOff,
          333,
          region + skOff,
          region + pkOff,
          region + ctxOff,
          ctxLong.length,
        ),
        X448DECAF_ERR_INVALID_SECRET_KEY,
      );
      assert.deepEqual(arena.readBytes(region, regionLen), snapshot);
    }
  });
});
