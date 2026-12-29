// CI grep (A-66 §1): ensure runtime code spawns Node child processes via process.execPath, never bare "node".
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PACKAGES_DIR = join(REPO_ROOT, 'packages');
const BARE_NODE_SPAWN = /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*(?:['"`])node(?:\.exe)?['"`]/u;

function walkSrc(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = lstatSync(full);
    if (st.isDirectory()) {
      if (name === 'node_modules' || name === 'dist' || name === 'test' || name === 'fixtures') continue;
      walkSrc(full, out);
    } else if (st.isFile() && /\.(?:ts|js|mjs|cjs)$/u.test(name)) {
      out.push(full);
    }
  }
  return out;
}

const files = walkSrc(PACKAGES_DIR).filter(f => relative(PACKAGES_DIR, f).split(sep).includes('src'));
let failures = 0;
for (const file of files) {
  const lines = readFileSync(file, 'utf8').split(/\r?\n/u);
  for (let i = 0; i < lines.length; i++) {
    if (BARE_NODE_SPAWN.test(lines[i])) {
      console.error(`Bare "node" spawn forbidden (use process.execPath): ${file}:${i + 1}`);
      failures++;
    }
  }
}

if (failures > 0) process.exit(1);
console.log(`Child process check passed (${files.length} source files checked; zero bare "node" spawns).`);
