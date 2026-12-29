// Run from the workspace root after building the CLI and its dependencies.
import assert from 'node:assert/strict';
import { copyFileSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const rawArgs = process.argv.slice(2);
let singleTarget;
const positional = [];
for (let i = 0; i < rawArgs.length; i++) {
  if (rawArgs[i] === '--target') {
    singleTarget = rawArgs[++i];
    assert(singleTarget === 'win32-x64' || singleTarget === 'linux-x64', 'Unsupported --target: ' + singleTarget);
  } else {
    positional.push(rawArgs[i]);
  }
}
const [stage, binaries] = positional;
assert(stage && binaries, 'Usage: node packaging/npm/stage.mjs [--target win32-x64|linux-x64] NEW_DIRECTORY VERIFIED_BINARIES');
const addon = 'better-sqlite3-multiple-ciphers';
const sources = {
  vault: 'packages/vault/codec',
  importers: 'packages/importers',
  'foundry-profiles': 'packages/profiles',
  'foundry-index': 'packages/index',
  'foundry-wizard': 'packages/wizard',
  [addon]: 'node_modules/' + addon,
};
const dependencies = {};
for (const [name, dir] of Object.entries(sources)) {
  dependencies[name] = JSON.parse(readFileSync(join(dir, 'package.json'))).version;
}

mkdirSync(stage);
const allowed = readFileSync('packaging/npm/allowlist.txt', 'utf8').trim().split(/\r?\n/);
for (const file of allowed) {
  assert(!file.includes('..') && !file.includes('\\') && !file.startsWith('/'));
  if (singleTarget && file.startsWith(`node_modules/${addon}/prebuilds/`) && !file.endsWith(`/${singleTarget}.node`)) {
    continue;
  }
  const destination = join(stage, file);
  mkdirSync(dirname(destination), { recursive: true });
  if (file === 'package.json') {
    const manifest = {
      name: 'foundry-v8-testers', version: '0.0.0-v8.0', private: true, license: 'MIT',
      type: 'module', engines: { node: '24.x' }, os: ['win32', 'linux'], cpu: ['x64'],
      bin: { foundry: 'bin/foundry.mjs' }, dependencies, bundleDependencies: Object.keys(sources),
    };
    writeFileSync(destination, JSON.stringify(manifest, null, 2) + '\n');
    continue;
  }
  let source;
  if (file.startsWith('node_modules/')) {
    const [, name, ...parts] = file.split('/');
    const relative = parts.join('/');
    assert(Object.hasOwn(sources, name));
    source = join(sources[name], relative);
    if (relative === 'package.json') {
      const { version, type, main, exports, imports, license, dependencies: declared, optionalDependencies } =
        JSON.parse(readFileSync(source));
      const runtime = { ...declared };
      let runtimeExports = exports;
      if (name === 'importers') {
        // The synthetic fixture generators stay in the checkout: the tester package exports the runtime entry only.
        assert.deepEqual(Object.keys(exports), ['.', './fixtures'], 'Review the exports of importers');
        runtimeExports = { '.': exports['.'] };
      }
      // node-addon-api supplies C++ headers only. Both compiled addons are already staged.
      if (name === addon) delete runtime['node-addon-api'];
      assert.equal(Object.keys(optionalDependencies ?? {}).length, 0, 'Review optional dependencies of ' + name);
      for (const [dependency, required] of Object.entries(runtime)) {
        assert.equal(dependencies[dependency], required, 'Review bundled dependency of ' + name + ': ' + dependency);
      }
      writeFileSync(destination, JSON.stringify({ name, version, type, main, exports: runtimeExports, imports, license, dependencies: runtime }, null, 2) + '\n');
      continue;
    }
    if (name === addon && relative.startsWith('prebuilds/')) {
      source = join(binaries, parts.at(-1));
    }
  } else if (file === 'LICENSE') {
    source = file;
  } else {
    source = join('packages/cli', file);
  }
  assert(lstatSync(source).isFile(), 'Expected a regular file: ' + resolve(source));
  copyFileSync(source, destination);
}
