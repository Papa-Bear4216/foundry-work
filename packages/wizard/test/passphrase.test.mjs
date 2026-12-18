import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { describe, it } from 'node:test';
import { PassphraseHolder } from '../dist/passphrase.js';

describe('PassphraseHolder (W3, B3, A-60)', () => {
  it('copies bytes into an unpooled Buffer, zeroes caller input, and wipes cleanly', () => {
    const holder = new PassphraseHolder(5000);
    assert.equal(holder.has(), false);
    assert.equal(holder.copy(), undefined);

    const input = Buffer.from('test-passphrase-bytes', 'utf8');
    holder.set(input);
    assert.equal(input.every(b => b === 0), true, 'caller input Buffer must be zeroed');
    assert.equal(holder.has(), true);

    const internal = holder.viewForTest();
    assert.ok(internal !== undefined);
    assert.equal(Buffer.from(internal).toString('utf8'), 'test-passphrase-bytes');

    const copy = holder.copy();
    assert.ok(copy !== undefined);
    assert.equal(copy.toString('utf8'), 'test-passphrase-bytes');
    copy.fill(0);
    assert.equal(Buffer.from(internal).toString('utf8'), 'test-passphrase-bytes', 'zeroing copy must not affect held');

    holder.wipe();
    assert.equal(holder.has(), false);
    assert.equal(holder.copy(), undefined);
    assert.equal(holder.viewForTest(), undefined);
    assert.equal(internal.every(b => b === 0), true, 'held Buffer must be zeroed on wipe');

    // Idempotent wipe
    holder.wipe();
    assert.equal(holder.has(), false);
  });

  it('wipes automatically after idleMs without touch(), and touch() extends the window', async () => {
    const holder = new PassphraseHolder(80);
    holder.set(Buffer.from('idle-secret', 'utf8'));
    const internal = holder.viewForTest();
    assert.ok(internal !== undefined);

    await new Promise(r => setTimeout(r, 45));
    assert.equal(holder.has(), true);
    holder.touch();

    await new Promise(r => setTimeout(r, 50));
    assert.equal(holder.has(), true, 'touch() must extend idle window');

    await new Promise(r => setTimeout(r, 70));
    assert.equal(holder.has(), false, 'idle timer must wipe passphrase');
    assert.equal(internal.every(b => b === 0), true, 'held Buffer must be zeroed on idle wipe');
  });
});
