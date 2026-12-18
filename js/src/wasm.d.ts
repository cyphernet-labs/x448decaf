import type {
  FieldDescriptor,
  ScratchArena,
  StructLayout,
  WasmRuntime,
  WasmRuntimeOptions,
} from 'decaf448/wasm';

export {
  DECAF448_PUBKEY_LEN,
  DECAF448_SCALAR_LEN,
  NULL_PTR,
  ScratchArena,
  createWasmRuntime,
  defLayout,
} from 'decaf448/wasm';

export type { FieldDescriptor, StructLayout, WasmRuntime, WasmRuntimeOptions };

export declare const X448DECAF_SHARED_KEY_LEN: 32;

export declare const X448DECAF_OK: 0;
export declare const X448DECAF_ERR_NULL_PTR: -1;
export declare const X448DECAF_ERR_INVALID_SECRET_KEY: -2;
export declare const X448DECAF_ERR_INVALID_PUBLIC_KEY: -3;
export declare const X448DECAF_ERR_INVALID_OUTPUT_LEN: -4;
export declare const X448DECAF_ERR_IDENTITY_SECRET: -5;

export declare const LAYOUTS: Readonly<{
  decaf448_seckey_t: StructLayout;
  decaf448_pubkey_t: StructLayout;
  x448decaf_shared_key_t: StructLayout;
}>;

export declare const REQUIRED_EXPORTS: readonly string[];

export declare function initSync(
  wasmSource: BufferSource | WebAssembly.Module,
  decaf448WasmSource?: BufferSource | WebAssembly.Module,
): WebAssembly.Exports;
export declare function isInitialized(): boolean;
export declare function ensureInitialized(): WebAssembly.Exports;
export declare function withScratch<T>(
  fn: (arena: ScratchArena, exports: Record<string, any>) => T,
): T;
export declare const raw: Record<string, any>;
