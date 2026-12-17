// TEST ONLY: child process for rekey-collection.test.mjs (B3 known limit, P-2c2b fix r1). It runs
// `foundry vault rekey <collection>` and stops its own process at the after-finish checkpoint: a hard stop, so no catch
// block and no guidance run. Arguments: <scratch dir> <foundry home> <collection>. All data is synthetic.
const [dir, home, collection] = process.argv.slice(2);
const { PASSPHRASE, runInline } = await import('./helpers.mjs');
await runInline(dir, ['vault', 'rekey', collection, '--vault', home, '--passphrase-stdin'], {
  stdin: `${PASSPHRASE}\n`,
  hooks: {
    rekeyCollectionCheckpoint: point => {
      if (point === 'after-finish') process.kill(process.pid, 'SIGKILL');
    },
  },
});
process.stdout.write('NOT STOPPED\n');
