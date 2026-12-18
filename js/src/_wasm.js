// Low-level freestanding WebAssembly runtime, linear-memory scratch arena, and
// C ABI layout definitions for `libx448decaf` (`include/x448decaf.h`), built on
// top of `decaf448/wasm`.

import {
  DECAF448_PUBKEY_LEN,
  DECAF448_SCALAR_LEN,
  LAYOUTS as DECAF_LAYOUTS,
  NULL_PTR,
  ScratchArena,
  createWasmRuntime,
  defLayout,
  initSync as initDecaf448Sync,
} from 'decaf448/wasm';

export {
  DECAF448_PUBKEY_LEN,
  DECAF448_SCALAR_LEN,
  NULL_PTR,
  ScratchArena,
  createWasmRuntime,
  defLayout,
};

export const X448DECAF_SHARED_KEY_LEN = 32;

export const X448DECAF_OK = 0;
export const X448DECAF_ERR_NULL_PTR = -1;
export const X448DECAF_ERR_INVALID_SECRET_KEY = -2;
export const X448DECAF_ERR_INVALID_PUBLIC_KEY = -3;
export const X448DECAF_ERR_INVALID_OUTPUT_LEN = -4;
export const X448DECAF_ERR_IDENTITY_SECRET = -5;

export const LAYOUTS = Object.freeze({
  decaf448_seckey_t: DECAF_LAYOUTS.decaf448_seckey_t,
  decaf448_pubkey_t: DECAF_LAYOUTS.decaf448_pubkey_t,
  x448decaf_shared_key_t: defLayout('x448decaf_shared_key_t', X448DECAF_SHARED_KEY_LEN, {
    bytes: { offset: 0, size: X448DECAF_SHARED_KEY_LEN },
  }),
});

export const REQUIRED_EXPORTS = Object.freeze([
  'x448decaf_exchange',
  'x448decaf_derive_key',
  'x448decaf_zeroize',
]);

const DEFAULT_X448_SCRATCH_PAGES = 8; // 512 KiB isolated above Wasm stack

const defaultRuntime = createWasmRuntime({
  name: 'x448decaf',
  requiredExports: REQUIRED_EXPORTS,
  zeroizeSymbol: 'x448decaf_zeroize',
  scratchPages: DEFAULT_X448_SCRATCH_PAGES,
});

/**
 * Synchronously initializes the `x448decaf` WebAssembly module (and optionally
 * `decaf448` when `decaf448WasmSource` is supplied) for Browser/Edge runtimes.
 */
export function initSync(wasmSource, decaf448WasmSource = undefined) {
  if (decaf448WasmSource !== undefined) {
    initDecaf448Sync(decaf448WasmSource);
  }
  return defaultRuntime.initSync(wasmSource);
}

export const isInitialized = defaultRuntime.isInitialized;
export const ensureInitialized = defaultRuntime.ensureInitialized;
export const withScratch = defaultRuntime.withScratch;
export const raw = defaultRuntime.raw;

// Automatic synchronous initialization on Node.js, Deno, and Bun.
const isServerJsRuntime =
  typeof process !== 'undefined' &&
  process.versions != null &&
  typeof process.versions.node === 'string';

if (isServerJsRuntime && !isInitialized()) {
  const fs = await import('node:fs');
  const path = await import('node:path');
  const distUrl = new URL('../wasm/x448decaf.wasm', import.meta.url);
  const explicitPath = process.env.X448DECAF_WASM_PATH;
  const libDir = process.env.X448DECAF_LIB_DIR;
  const libDirCandidate = libDir ? path.join(libDir, 'x448decaf.wasm') : null;

  if (explicitPath && fs.existsSync(explicitPath)) {
    initSync(fs.readFileSync(explicitPath));
  } else if (libDirCandidate && fs.existsSync(libDirCandidate)) {
    initSync(fs.readFileSync(libDirCandidate));
  } else if (fs.existsSync(distUrl)) {
    initSync(fs.readFileSync(distUrl));
  } else {
    const { ensureWasmBuilt } = await import('../scripts/build-wasm.js');
    const wasmPath = ensureWasmBuilt({ distOut: false });
    initSync(fs.readFileSync(wasmPath));
  }
}
