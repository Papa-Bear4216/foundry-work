// P-5b CLI tests: A-63 home pointer, init --json, W5 .init-* cleanup & crash stages, W4 vault verify-recovery.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { pointerPath, writeHomePointer } from 'foundry-wizard/pointer';
import { INIT_MARKER, initMarkerContent } from '../dist/commands.js';
import { initVault, PASSPHRASE, runBin, runInline, scratch } from './helpers.mjs';

function snapshotTree(root) {
  const out = new Map();
  const walk = (rel) => {
    const full = rel ? join(root, rel) : root;
    for (const name of readdirSync(full).sort()) {
      const childRel = rel ? `${rel}/${name}` : name;
      const childFull = join(full, name);
      const st = statSync(childFull);
      if (st.isDirectory()) walk(childRel);
      else out.set(childRel, createHash('sha256').update(readFileSync(childFull)).digest('hex'));
    }
  };
  walk('');
  return out;
}

function isolatedEnv(dir) {
  const localApp = join(dir, 'localappdata');
  const xdg = join(dir, 'xdg');
  const userHome = join(dir, 'userhome');
  mkdirSync(localApp, { recursive: true });
  mkdirSync(xdg, { recursive: true });
  mkdirSync(userHome, { recursive: true });
  return {
    BACKTHOUGHT_HOME: undefined,
    FOUNDRY_HOME: undefined,
    LOCALAPPDATA: localApp,
    XDG_CONFIG_HOME: xdg,
    HOME: userHome,
    USERPROFILE: userHome,
  };
}

test('A-63 bad pointer fails closed with no fallback and no path leak; explicit overrides bypass it', async t => {
  const dir = scratch(t);
  const env = isolatedEnv(dir);
  const ptr = pointerPath(env);
  mkdirSync(dirname(ptr), { recursive: true });
  const secretPath = join(dir, 'SECRET-POINTER-LEAK-CHECK');
  writeFileSync(ptr, JSON.stringify({ version: 1, home: '\\bad-relative\\' + secretPath }));

  // No fallback to default home on vault status, vault reminder, or check
  for (const argv of [['vault', 'status'], ['vault', 'reminder'], ['check']]) {
    const res = runBin(dir, argv, { env });
    assert.equal(res.code, 2, `${argv.join(' ')} must fail on bad pointer`);
    assert.match(res.stderr, /BackThought home pointer is invalid\. Run the setup wizard to repair it\. \[INVALID_HOME_POINTER\]/u);
    assert.ok(!res.stderr.includes(secretPath), 'pointer content must not leak');
    assert.ok(!res.stderr.includes(ptr), 'pointer path must not leak');
  }

  // --help and --version still work with a bad pointer
  assert.equal(runBin(dir, ['--help'], { env }).code, 0);
  assert.equal(runBin(dir, ['--version'], { env }).code, 0);

  // Explicit --vault and FOUNDRY_HOME bypass the bad pointer completely
  const overrideHome = join(dir, 'override-vault');
  const initRes = runBin(dir, ['init', '--vault', overrideHome, '--passphrase-stdin', '--json'], { env, stdin: PASSPHRASE + '\n' });
  assert.equal(initRes.code, 0, initRes.stderr);
  assert.equal(runBin(dir, ['vault', 'verify', '--vault', overrideHome], { env }).code, 0);
  assert.equal(runBin(dir, ['vault', 'verify'], { env: { ...env, BACKTHOUGHT_HOME: overrideHome } }).code, 0);

  // Valid pointer resolves without --vault or FOUNDRY_HOME
  rmSync(ptr, { force: true });
  writeHomePointer(overrideHome, env);
  assert.equal(runBin(dir, ['vault', 'verify'], { env }).code, 0);
});

test('W4 init --json reveals recovery key only after vault rename', async t => {
  const dir = scratch(t);
  const home = join(dir, 'home');
  const failed = await runInline(dir, ['init', '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: PASSPHRASE + '\n',
    hooks: { failBeforeInitRename: true },
  });
  assert.equal(failed.code, 2);
  assert.equal(failed.stdout, '');
  assert.equal(existsSync(join(home, 'vault')), false);

  const ok = await runInline(dir, ['init', '--vault', home, '--passphrase-stdin', '--json'], {
    stdin: PASSPHRASE + '\n',
  });
  assert.equal(ok.code, 0, ok.stderr);
  const parsed = JSON.parse(ok.stdout);
  assert.equal(parsed.ok, true);
  assert.match(parsed.recoveryKey, /^1(?:-[A-Z2-7]{4}){14}$/u);
  assert.equal(existsSync(join(home, 'vault', 'VAULT.json')), true);
});

test('W5 init cleans up empty or owned .init-* leftover and recovers from crashes at every cleanup stage', async t => {
  const dir = scratch(t);

  // Empty .init-<16hex> leftover removed with plain rmdir
  const emptyHome = join(dir, 'empty-stage');
  mkdirSync(join(emptyHome, '.init-0123456789abcdef'), { recursive: true });
  const emptyRes = await runInline(dir, ['init', '--vault', emptyHome, '--passphrase-stdin'], { stdin: PASSPHRASE + '\n' });
  assert.equal(emptyRes.code, 0, emptyRes.stderr);
  assert.deepEqual(readdirSync(emptyHome), ['vault']);

  // Crash at each cleanup stage (after-claim, after-entry, after-marker) is recoverable
  for (const stage of ['after-claim', 'after-entry', 'after-marker']) {
    const h = join(dir, `crash-${stage}`);
    const seed = await runInline(dir, ['init', '--vault', h, '--passphrase-stdin'], {
      stdin: PASSPHRASE + '\n',
      hooks: { failBeforeInitRename: true },
    });
    assert.equal(seed.code, 2);

    const crashed = await runInline(dir, ['init', '--vault', h, '--passphrase-stdin'], {
      stdin: PASSPHRASE + '\n',
      hooks: {
        initCleanupCheckpoint: (point) => {
          if (point === stage) throw new Error(`simulated crash at ${stage}`);
        },
      },
    });
    assert.equal(crashed.code, 2, `crash at ${stage} should fail`);
    assert.equal(existsSync(join(h, 'vault')), false);

    // Next init recovers cleanly from the interrupted cleanup
    const recovered = await runInline(dir, ['init', '--vault', h, '--passphrase-stdin'], { stdin: PASSPHRASE + '\n' });
    assert.equal(recovered.code, 0, `recovery from ${stage} failed: ${recovered.stderr}`);
    assert.deepEqual(readdirSync(h), ['vault']);
  }

  // Regular settings.json and wizard-state.json are allowed by init; symlink settings.json is refused
  const preInitHome = join(dir, 'pre-init');
  mkdirSync(preInitHome, { recursive: true });
  writeFileSync(join(preInitHome, 'settings.json'), JSON.stringify({ version: 1, tier: 1 }));
  writeFileSync(join(preInitHome, 'wizard-state.json'), JSON.stringify({ version: 1, completedStep: 2, recoveryKeyConfirmed: false }));
  const preRes = await runInline(dir, ['init', '--vault', preInitHome, '--passphrase-stdin'], { stdin: PASSPHRASE + '\n' });
  assert.equal(preRes.code, 0, preRes.stderr);
  assert.ok(existsSync(join(preInitHome, 'vault', 'VAULT.json')));

  // Symlink inside owned .init-* leftover is refused and deleted nothing
  const linkHome = join(dir, 'link-inside');
  const stageDir = join(linkHome, '.init-abcdef0123456789');
  const outside = join(dir, 'outside-target');
  mkdirSync(stageDir, { recursive: true });
  mkdirSync(outside, { recursive: true });
  writeFileSync(join(outside, 'precious.txt'), 'keep');
  writeFileSync(join(stageDir, INIT_MARKER), initMarkerContent());
  let linkMade = false;
  try {
    symlinkSync(outside, join(stageDir, 'linked'), 'junction');
    linkMade = true;
  } catch {
    // Ignore if OS refuses junctions/symlinks
  }
  if (linkMade) {
    const refused = await runInline(dir, ['init', '--vault', linkHome, '--passphrase-stdin'], { stdin: PASSPHRASE + '\n' });
    assert.equal(refused.code, 2);
    assert.match(refused.stderr, /\[NOT_EMPTY\]/u);
    assert.equal(existsSync(join(outside, 'precious.txt')), true);
  }
});

test('W5 concurrent inits serialize on the home lock and never publish a partial vault', async t => {
  const dir = scratch(t);
  const home = join(dir, 'concurrent');
  const [a, b] = await Promise.all([
    runInline(dir, ['init', '--vault', home, '--passphrase-stdin', '--json'], { stdin: PASSPHRASE + '\n' }),
    runInline(dir, ['init', '--vault', home, '--passphrase-stdin', '--json'], { stdin: PASSPHRASE + '\n' }),
  ]);
  const codes = [a.code, b.code].sort();
  assert.deepEqual(codes, [0, 2], `exactly one init should succeed and one refuse: a=${a.code}/${a.stderr}, b=${b.code}/${b.stderr}`);
  assert.equal((await runInline(dir, ['vault', 'verify', '--vault', home])).code, 0);
});

test('W4 vault verify-recovery is 0-KDF, strictly read-only (byte-identical home), and distinguishes invalid key vs corrupt vault', async t => {
  const dir = scratch(t);
  const { home, recoveryKey } = await initVault(dir);
  const before = snapshotTree(home);

  // Valid recovery key -> ok:true, 0 KDF, byte-identical home (not even a lock file touched)
  const ok = await runInline(dir, ['vault', 'verify-recovery', '--vault', home, '--recovery-key-stdin', '--json'], {
    stdin: recoveryKey + '\n',
  });
  assert.equal(ok.code, 0, ok.stderr);
  assert.equal(ok.kdf, 0);
  assert.deepEqual(JSON.parse(ok.stdout), { ok: true });
  assert.deepEqual(snapshotTree(home), before, 'verify-recovery must leave the home and vault byte-identical');

  // Malformed key -> RECOVERY_KEY_INVALID
  const malformed = await runInline(dir, ['vault', 'verify-recovery', '--vault', home, '--recovery-key-stdin', '--json'], {
    stdin: 'not-a-valid-key\n',
  });
  assert.equal(malformed.code, 2);
  assert.equal(malformed.kdf, 0);
  assert.match(malformed.stderr, /\[RECOVERY_KEY_INVALID\]/u);

  // Valid format but wrong vault's recovery key -> RECOVERY_KEY_INVALID
  const otherDir = join(dir, 'other-vault');
  mkdirSync(otherDir, { recursive: true });
  const other = await initVault(otherDir);
  const wrongKey = await runInline(dir, ['vault', 'verify-recovery', '--vault', home, '--recovery-key-stdin', '--json'], {
    stdin: other.recoveryKey + '\n',
  });
  assert.equal(wrongKey.code, 2);
  assert.equal(wrongKey.kdf, 0);
  assert.match(wrongKey.stderr, /\[RECOVERY_KEY_INVALID\]/u);
  assert.deepEqual(snapshotTree(home), before);

  // Corrupt keyring -> distinct error even when combined with malformed recovery input (NOT RECOVERY_KEY_INVALID)
  writeFileSync(join(home, 'vault', 'keyring', 'keyring.json'), '{corrupt');
  for (const keyInput of [recoveryKey, 'malformed-key']) {
    const corrupt = await runInline(dir, ['vault', 'verify-recovery', '--vault', home, '--recovery-key-stdin', '--json'], {
      stdin: keyInput + '\n',
    });
    assert.equal(corrupt.code, 2);
    assert.doesNotMatch(corrupt.stderr, /\[RECOVERY_KEY_INVALID\]/u);
  }
});
