// TEST ONLY: `--import` preload for the wizard memory gate. It runs INSIDE the measured `foundry wizard` process: it
// watches stdout for the printed address, then drives a whole session over loopback HTTP (token exchange, the page
// and its files, heartbeat, step 1 with its `foundry check` child, close beacon). The HTTP client is counted in the
// measured peak, so the number is an upper bound for the wizard server alone. On failure it writes DRIVER_FAILED to
// stderr; the wizard then ends at its --timeout.
// Fix r1 B6: the wizard's OWN peak comes from inside the process: at exit the driver writes
// `WIZARD_OWN_PEAK_KIB=<process.resourceUsage().maxRSS>` to stderr (this process only, never its children; on Linux
// wait4 would fold a reaped child's peak into the number).
import { Buffer } from 'node:buffer';
import { randomBytes } from 'node:crypto';
import { writeSync } from 'node:fs';
import { request } from 'node:http';
import process from 'node:process';
import { ownPeakRssKiB } from '../../../cli/test/gates/peak-rss.mjs';

process.on('exit', () => {
  writeSync(2, `WIZARD_OWN_PEAK_KIB=${ownPeakRssKiB()}\n`);
});

function http(port, method, path, headers, body = '') {
  return new Promise((resolveReq, rejectReq) => {
    const req = request({ host: '127.0.0.1', port, method, path, headers, agent: false }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolveReq({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', rejectReq);
    if (body) req.write(body);
    req.end();
  });
}

async function drive(url) {
  const parsed = new URL(url);
  const port = Number(parsed.port);
  const host = `127.0.0.1:${port}`;
  const origin = `http://127.0.0.1:${port}`;
  const ex = await http(port, 'GET', `/?token=${parsed.searchParams.get('token')}`, { Host: host });
  if (ex.status !== 303) throw new Error(`exchange ${ex.status}`);
  const cookie = (ex.headers['set-cookie']?.[0] ?? '').split(';')[0];
  for (const path of ['/', '/wizard.css', '/wizard.js']) {
    const res = await http(port, 'GET', path, { Host: host, Cookie: cookie });
    if (res.status !== 200) throw new Error(`${path} ${res.status}`);
  }
  const page = randomBytes(16).toString('hex'); // the page-instance id (fix r1 B2)
  const post = path => http(port, 'POST', path, { Host: host, Origin: origin, Cookie: cookie }, page);
  let closedSent = false;
  try {
    if ((await post('/api/heartbeat')).status !== 204) throw new Error('heartbeat');
    const step1 = await post('/api/step/1');
    const result = JSON.parse(step1.body);
    if (step1.status !== 200 || result.ok !== true || result.check.partial
      || !result.check.disk.fileSystem || !Number.isSafeInteger(result.check.disk.freeBytes)) {
      const detail = `status=${step1.status} ok=${String(result.ok)} partial=${String(result.check?.partial)} `
        + `fs=${String(result.check?.disk?.fileSystem)} free=${String(result.check?.disk?.freeBytes)} `
        + `err=${String(result.error ?? '')}`;
      throw new Error(`incomplete step 1 (${detail})`);
    }
    if ((await post('/api/heartbeat')).status !== 204) throw new Error('heartbeat 2');
    closedSent = true;
    if ((await post('/api/close')).status !== 204) throw new Error('close');
    process.stderr.write('DRIVER_DONE\n');
  } finally {
    if (!closedSent) await post('/api/close').catch(() => {});
  }
}

const write = process.stdout.write.bind(process.stdout);
let seen = '';
let started = false;
process.stdout.write = (chunk, ...rest) => {
  if (!started) {
    seen += String(chunk);
    const match = /http:\/\/127\.0\.0\.1:[0-9]+\/\?token=[0-9a-f]{64}/u.exec(seen);
    if (match) {
      started = true;
      setImmediate(() => {
        drive(match[0]).catch(error => { process.stderr.write(`DRIVER_FAILED ${error.message}\n`); });
      });
    }
  }
  return write(chunk, ...rest);
};
