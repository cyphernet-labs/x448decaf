#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(SCRIPT_DIR, '..');
const REPO_ROOT = path.resolve(PKG_ROOT, '..');

const EXPORTED_SYMBOLS = [
  'x448decaf_exchange',
  'x448decaf_derive_key',
  'x448decaf_zeroize',
];

function fnv1a64Hex(input) {
  let hash = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  const bytes = Buffer.from(input, 'utf8');
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]);
    hash = (hash * prime) & mask;
  }
  return hash.toString(16).padStart(16, '0');
}

function findZigExecutable() {
  const explicit = process.env.ZIG;
  if (explicit && explicit.length > 0 && fs.existsSync(explicit)) {
    return explicit;
  }
  const pathDirs = (process.env.PATH ?? '').split(path.delimiter).filter(Boolean);
  const candidates = [...pathDirs, '/opt/homebrew/bin', '/usr/local/bin', '/usr/bin'];
  const exeName = process.platform === 'win32' ? 'zig.exe' : 'zig';
  for (const dir of candidates) {
    const full = path.join(dir, exeName);
    if (fs.existsSync(full)) {
      return full;
    }
  }
  throw new Error(
    'Failed to locate `zig` executable (install Zig 0.17.1+, set ZIG=/path/to/zig, or set X448DECAF_WASM_PATH)',
  );
}

function collectSourceFingerprint(labeledDirs) {
  const records = [];
  for (const [label, dir] of labeledDirs) {
    if (!fs.existsSync(dir)) continue;
    const real = fs.realpathSync(dir);
    for (const entry of fs.readdirSync(real).sort()) {
      if (!entry.endsWith('.zig') && !entry.endsWith('.h')) continue;
      const full = path.join(real, entry);
      const stat = fs.statSync(full);
      if (stat.isFile()) {
        records.push(`${label}/${entry}:${stat.size}:${Math.trunc(stat.mtimeMs)}`);
      }
    }
  }
  return records.join('|');
}

function resolveSources() {
  const bundledZig = path.join(PKG_ROOT, 'zig');
  const bundledCApi = path.join(bundledZig, 'src', 'c_api.zig');
  const bundledDecafRoot = path.join(bundledZig, 'decaf448_src', 'root.zig');
  if (fs.existsSync(bundledCApi) && fs.existsSync(bundledDecafRoot)) {
    return {
      srcDir: fs.realpathSync(path.join(bundledZig, 'src')),
      includeDir: fs.realpathSync(path.join(bundledZig, 'include')),
      decafSrcDir: fs.realpathSync(path.join(bundledZig, 'decaf448_src')),
      decafIncludeDir: fs.existsSync(path.join(bundledZig, 'decaf448_include'))
        ? fs.realpathSync(path.join(bundledZig, 'decaf448_include'))
        : path.join(bundledZig, 'decaf448_include'),
    };
  }

  const repoCApi = path.join(REPO_ROOT, 'src', 'c_api.zig');
  const repoDecafRoot = path.join(REPO_ROOT, 'deps', 'decaf448', 'src', 'root.zig');
  if (fs.existsSync(repoCApi) && fs.existsSync(repoDecafRoot)) {
    return {
      srcDir: path.join(REPO_ROOT, 'src'),
      includeDir: path.join(REPO_ROOT, 'include'),
      decafSrcDir: path.join(REPO_ROOT, 'deps', 'decaf448', 'src'),
      decafIncludeDir: path.join(REPO_ROOT, 'deps', 'decaf448', 'include'),
    };
  }

  throw new Error(
    'Zig sources not found and prebuilt wasm/x448decaf.wasm is missing; run `npm run build:wasm` or set X448DECAF_WASM_PATH',
  );
}

/**
 * Resolves or compiles `x448decaf.wasm` on demand using Zig `0.17.1+`.
 *
 * Resolution order:
 * 1. `X448DECAF_WASM_PATH` environment variable (explicit `.wasm` file path)
 * 2. `X448DECAF_LIB_DIR` environment variable (`<dir>/x448decaf.wasm`)
 * 3. Bundled `js/wasm/x448decaf.wasm` (unless `forceRebuild` or `distOut` is set)
 * 4. Cached `wasm32-freestanding` build under `os.tmpdir()` compiled via `zig build-exe`
 */
export function ensureWasmBuilt({ distOut = false, forceRebuild = false } = {}) {
  if (!distOut && !forceRebuild) {
    const explicitWasm = process.env.X448DECAF_WASM_PATH;
    if (explicitWasm && fs.existsSync(explicitWasm)) {
      return explicitWasm;
    }
    const libDir = process.env.X448DECAF_LIB_DIR;
    if (libDir) {
      const candidate = path.join(libDir, 'x448decaf.wasm');
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    }
    const distWasm = path.join(PKG_ROOT, 'wasm', 'x448decaf.wasm');
    if (fs.existsSync(distWasm)) {
      return distWasm;
    }
  }

  const zigBin = findZigExecutable();
  const optimize = process.env.X448DECAF_ZIG_OPTIMIZE || 'ReleaseSmall';
  const { srcDir, includeDir, decafSrcDir, decafIncludeDir } = resolveSources();

  const fingerprint = collectSourceFingerprint([
    ['x448_src', srcDir],
    ['x448_inc', includeDir],
    ['decaf_src', decafSrcDir],
    ['decaf_inc', decafIncludeDir],
  ]);
  const cacheHash = fnv1a64Hex(`x448decaf-wasm-0.2.0|${optimize}|${fingerprint}`);
  const cacheDir = path.join(os.tmpdir(), `x448decaf-wasm-${cacheHash}`);
  const cachedWasm = path.join(cacheDir, 'x448decaf.wasm');

  const outPath = distOut ? path.join(PKG_ROOT, 'wasm', 'x448decaf.wasm') : cachedWasm;

  if (!forceRebuild && fs.existsSync(outPath)) {
    return outPath;
  }

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const localCache = path.join(cacheDir, 'zig-local-cache');
  const globalCache = path.join(cacheDir, 'zig-global-cache');
  fs.mkdirSync(localCache, { recursive: true });
  fs.mkdirSync(globalCache, { recursive: true });

  const tmpOut = `${outPath}.${process.pid}.tmp`;
  // Zig resets per-module flags after `-M`, so repeat `-target` and `-O` for `decaf448`.
  const args = [
    'build-exe',
    '-fno-entry',
    '-fstrip',
    ...EXPORTED_SYMBOLS.map((sym) => `--export=${sym}`),
    `-femit-bin=${tmpOut}`,
    '--dep',
    'decaf448',
    '-target',
    'wasm32-freestanding',
    `-O${optimize}`,
    `-Mroot=${path.join(srcDir, 'c_api.zig')}`,
    '-target',
    'wasm32-freestanding',
    `-O${optimize}`,
    `-Mdecaf448=${path.join(decafSrcDir, 'root.zig')}`,
  ];

  execFileSync(zigBin, args, {
    stdio: 'inherit',
    env: {
      ...process.env,
      ZIG_LOCAL_CACHE_DIR: localCache,
      ZIG_GLOBAL_CACHE_DIR: globalCache,
    },
  });

  fs.renameSync(tmpOut, outPath);
  return outPath;
}

const isCli =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isCli) {
  const args = new Set(process.argv.slice(2));
  const distOut = args.has('--dist');
  const forceRebuild = args.has('--force');
  const out = ensureWasmBuilt({ distOut, forceRebuild });
  const sizeBytes = fs.statSync(out).size;
  console.log(`Built ${out} (${sizeBytes} bytes)`);
}
