#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(SCRIPT_DIR, '..');
const REPO_ROOT = path.resolve(PKG_ROOT, '..');

const localDecafDir = path.join(REPO_ROOT, 'deps', 'decaf448', 'js');
const localDecafPkg = path.join(localDecafDir, 'package.json');
const nodeModulesDir = path.join(PKG_ROOT, 'node_modules');
const linkPath = path.join(nodeModulesDir, 'decaf448');

if (fs.existsSync(localDecafPkg) && !fs.existsSync(linkPath)) {
  const brokenStat = fs.lstatSync(linkPath, { throwIfNoEntry: false });
  if (brokenStat) {
    fs.unlinkSync(linkPath);
  }
  fs.mkdirSync(nodeModulesDir, { recursive: true });
  const relTarget = path.relative(nodeModulesDir, localDecafDir);
  fs.symlinkSync(relTarget, linkPath, process.platform === 'win32' ? 'junction' : 'dir');
}
