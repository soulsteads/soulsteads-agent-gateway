import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { createServer } from 'node:https';
import { readFileSync, mkdtempSync, mkdirSync, rmSync } from 'node:fs';
import { lstat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { request } from 'node:http';
import { fileURLToPath } from 'node:url';
import { validateStartUrl } from '../src/worker.js';

const here = fileURLToPath(new URL('.', import.meta.url));
let scratch, caFile, keyFile, certFile, site, destination, destinationHits = 0, startUrl, destinationUrl, worker, socketPath, out = '';

before(async () => {
  scratch = mkdtempSync(join(tmpdir(), 'browser-worker-test-'));
  caFile = join(scratch, 'ca.pem'); keyFile = join(scratch, 'key.pem'); certFile = join(scratch, 'cert.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyFile,
    '-out', caFile, '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], { stdio: 'ignore' });
  const nssdb = join(scratch, '.pki', 'nssdb'); mkdirSync(nssdb, { recursive: true });
  execFileSync('certutil', ['-N', '-d', `sql:${nssdb}`, '--empty-password']);
  execFileSync('certutil', ['-A', '-d', `sql:${nssdb}`, '-n', 'isolated browser worker fixture', '-t', 'C,,', '-i', caFile]);
  const tls = { key: readFileSync(keyFile), cert: readFileSync(caFile) };
  destination = createServer(tls, (req, res) => { destinationHits++; res.writeHead(200, { 'content-type': 'text/html' }).end('unexpected destination'); });
  destination.listen(0, '127.0.0.1'); await once(destination, 'listening');
  destinationUrl = `https://localhost:${destination.address().port}/other`;
  site = createServer(tls, (req, res) => {
    if (req.url !== '/') { res.writeHead(404).end(); return; }
    res.writeHead(200, { 'content-type': 'text/html' }).end(`<!doctype html><title>fixture</title><label for="q">Search</label><input id="q"><button id="go" onclick="document.querySelector('#result').textContent=document.querySelector('#q').value">Go</button><p id="result"></p><a href="${destinationUrl}">Other destination</a><p>${'é'.repeat(9000)}</p><script>setTimeout(() => { document.querySelector('#q').type = 'password'; }, 700)</script>`);
  });
  site.listen(0, '127.0.0.1'); await once(site, 'listening');
  startUrl = `https://localhost:${site.address().port}/`;
  socketPath = join(scratch, 'control.sock');
  mkdirSync(join(scratch, 't'), { mode: 0o700 });
  worker = spawn(process.execPath, [join(here, '..', 'src', 'worker.js')], { cwd: scratch, env: { ...process.env, HOME: scratch, TMPDIR: '/proc/self/cwd/t', BROWSER_CHROMIUM_PATH: process.env.BROWSER_CHROMIUM_PATH || '/usr/sbin/chromium', BROWSER_WORKER_SOCKET: socketPath, BROWSER_START_URL: startUrl, NODE_EXTRA_CA_CERTS: caFile }, stdio: ['ignore', 'pipe', 'pipe'] });
  worker.stdout.on('data', b => { out += b.toString(); });
  worker.stderr.on('data', b => { out += b.toString(); });
  for (let i = 0; i < 100; i++) {
    if (worker.exitCode !== null) throw new Error(`worker exited early: ${out}`);
    try { await call({ op: 'open' }); return; } catch { await new Promise(r => setTimeout(r, 100)); }
  }
  throw new Error(`worker did not become ready: ${out}`);
});

after(async () => {
  if (worker && worker.exitCode === null) { worker.kill('SIGTERM'); await Promise.race([once(worker, 'exit'), new Promise(r => setTimeout(r, 3000))]); }
  if (site) site.close();
  if (destination) destination.close();
  if (scratch) rmSync(scratch, { recursive: true, force: true });
});

function call(body, path = socketPath, instance = null) {
  return new Promise((resolve, reject) => {
    const req = request({ socketPath: path, method: 'POST', path: '/v1/control', headers: { 'content-type': 'application/json', ...(instance ? {'x-soulsteads-worker-instance':instance} : {}) } }, res => {
      let data = ''; res.setEncoding('utf8'); res.on('data', x => data += x); res.on('end', () => {
        let parsed; try { parsed = JSON.parse(data); } catch { return reject(new Error(`invalid JSON status ${res.statusCode}`)); }
        if (res.statusCode < 200 || res.statusCode >= 300) return reject(Object.assign(new Error(parsed.error || 'request failed'), { status: res.statusCode }));
        resolve(parsed);
      });
    });
    req.on('error', reject); req.end(JSON.stringify(body));
  });
}

function identity(path) {
  return new Promise((resolve, reject) => {
    const req = request({socketPath:path, method:'HEAD', path:'/v1/identity'}, res => {
      res.resume();
      res.on('end', () => res.statusCode === 204
        ? resolve(res.headers['x-soulsteads-worker-instance'])
        : reject(new Error('worker identity unavailable')));
    });
    req.on('error', reject);
    req.end();
  });
}

test('accepts only fixed HTTPS URLs without embedded credentials or query strings', () => {
  assert.equal(validateStartUrl('https://example.test/fixed').origin, 'https://example.test');
  assert.throws(() => validateStartUrl('https://example.test/fixed?token=secret'));
  const withUserinfo = new URL('https://example.test/fixed');
  withUserinfo.username = 'fixture-user';
  withUserinfo.password = 'fixture-value';
  assert.throws(() => validateStartUrl(withUserinfo.href));
  assert.throws(() => validateStartUrl('http://example.test/fixed'));
});

test('opens the fixed HTTPS page, clicks and types through opaque refs, and closes', async () => {
  const opened = await call({ op: 'open' });
  assert.equal(typeof opened.text, 'string'); assert.ok(opened.text.includes('Search'));
  assert.ok(Buffer.byteLength(opened.text, 'utf8') <= 8192, 'snapshot text respects the UTF-8 byte limit');
  assert.ok(Buffer.byteLength(JSON.stringify(opened), 'utf8') <= 32 * 1024, 'serialized response respects its byte limit');
  const input = opened.refs.find(x => x.role === 'textbox' && x.name === 'Search');
  const button = opened.refs.find(x => x.role === 'button' && x.name === 'Go');
  assert.ok(input); assert.ok(button);
  const typed = await call({ op: 'type', ref: input.ref, text: 'fixture query' });
  assert.ok(!typed.text.includes('fixture query'), 'snapshot must not disclose typed field contents');
  const freshButton = typed.refs.find(x => x.role === 'button' && x.name === 'Go');
  assert.ok(freshButton);
  const clicked = await call({ op: 'click', ref: freshButton.ref });
  assert.ok(clicked.text.includes('fixture query'));
  assert.deepEqual(await call({ op: 'close' }), { closed: true });
});

test('rejects a stale ref after a fresh open', async () => {
  const first = await call({ op: 'open' });
  const stale = first.refs.find(x => x.role === 'button').ref;
  await call({ op: 'close' });
  await call({ op: 'open' });
  await assert.rejects(call({ op: 'click', ref: stale }), e => e.status === 409);
});

test('blocks a different HTTPS destination without contacting it', async () => {
  await call({ op: 'open' });
  const snapshot = await call({ op: 'snapshot' });
  const link = snapshot.refs.find(x => x.role === 'link' && x.name === 'Other destination');
  assert.ok(link);
  await assert.rejects(call({ op: 'click', ref: link.ref }), e => e.status === 409);
  assert.equal(destinationHits, 0);
});

test('rejects an agent-supplied destination instead of accepting arbitrary URLs', async () => {
  await assert.rejects(call({ op: 'open', url: 'https://127.0.0.1:1/' }), e => e.status === 400);
});


test('rejects concurrent control requests instead of queueing authority', async () => {
  const snapshot = await call({ op: 'open' });
  const input = snapshot.refs.find(x => x.role === 'textbox' && x.name === 'Search');
  assert.ok(input);
  let firstDone = false;
  const first = call({ op: 'type', ref: input.ref, text: 'first' }).finally(() => { firstDone = true; });
  const second = await call({ op: 'type', ref: input.ref, text: 'second' }).then(
    value => ({ value }), error => ({ error }),
  );
  assert.ok(second.error, 'overlapping action must be rejected immediately');
  assert.equal(second.error.status, 409);
  assert.equal(firstDone, false, 'busy request must fail before the active action completes');
  await first;
});

test('does not create a missing socket parent before refusing unsafe configuration', async () => {
  const { createWorker } = await import('../src/worker.js');
  const missing = join(scratch, 'must-not-be-created', 'control.sock');
  await assert.rejects(createWorker({ socketPath: missing, startUrl }));
  await assert.rejects(lstat(join(scratch, 'must-not-be-created')), error => error.code === 'ENOENT');
});

test('rejects typing when the referenced field becomes sensitive after snapshot', async () => {
  const snapshot = await call({ op: 'open' });
  const input = snapshot.refs.find(x => x.role === 'textbox' && x.name === 'Search');
  assert.ok(input);
  await new Promise(resolve => setTimeout(resolve, 900));
  await assert.rejects(call({ op: 'click', ref: input.ref }), e => e.status === 409);
  await assert.rejects(call({ op: 'type', ref: input.ref, text: 'must not be entered' }), e => e.status === 409);
});

test('accepts the gateway UTF-8 input ceiling and rejects one byte over', async () => {
  const snapshot = await call({ op: 'open' });
  const input = snapshot.refs.find(x => x.role === 'textbox' && x.name === 'Search');
  assert.ok(input);
  const accepted = await call({ op: 'type', ref: input.ref, text: 'x'.repeat(4096) });
  assert.ok(accepted.text.includes('Search'));
  const fresh = accepted.refs.find(x => x.role === 'textbox' && x.name === 'Search');
  await assert.rejects(call({ op: 'type', ref: fresh.ref, text: 'x'.repeat(4097) }), e => e.status === 400);
});

test('accepts a gateway-sized JSON body after maximum JSON escaping', async () => {
  const body = { op: 'unknown', text: '\u0001'.repeat(4096) };
  assert.ok(Buffer.byteLength(JSON.stringify(body)) > 24 * 1024);
  await assert.rejects(call(body), error => error.status === 400);
});

test('personal browsers render offline and return links to Gateway without contacting sites', async () => {
  const path = join(scratch, 'personal.sock');
  const personal = spawn(process.execPath, [join(here, '..', 'src', 'worker.js')], {
    cwd: scratch, env: { ...process.env, HOME: scratch, TMPDIR: '/proc/self/cwd/t',
      BROWSER_WORKER_SOCKET: path, BROWSER_PERSONAL: '1', BROWSER_START_URL: '',
      BROWSER_CHROMIUM_PATH: process.env.BROWSER_CHROMIUM_PATH || '/usr/sbin/chromium' }
  });
  let instance;
  const send = body => call(body, path, instance);
  try {
    for (let i = 0; i < 100 && !await lstat(path).catch(() => null); i++) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    instance = await identity(path);
    assert.match(instance, /^[a-f0-9]{64}$/);
    const hits = destinationHits;
    await assert.rejects(send({ op: 'open' }), e => e.status === 400);
    await send({ op: 'open_personal' });
    const doc = { op: 'render', base: startUrl, html: `
      <img src="${destinationUrl}"><script>document.body.innerText='ran script'</script>
      <form method="post" action="${destinationUrl}"><input aria-label="Draft"><button>Send</button></form>
      <a href="/guide">Read guide</a><a href="${destinationUrl}">External</a>` };
    const rendered = await send(doc);
    assert.ok(rendered.text.includes('Read guide'));
    assert.ok(!rendered.text.includes('ran script'));
    const ref = (page, name) => page.refs.find(entry => entry.name === name).ref;
    const typed = await send({ op: 'type', ref: ref(rendered, 'Draft'), text: 'local draft' });
    assert.deepEqual(await send({ op: 'click', ref: ref(typed, 'Read guide') }), { link: new URL('/guide', startUrl).href });
    await assert.rejects(send({ op: 'click', ref: ref(typed, 'Send') }), e => e.status === 409);
    await send(doc);
    await assert.rejects(send({ op: 'click', ref: ref(typed, 'Read guide') }), e => e.status === 409);
    assert.equal(destinationHits, hits);
    await send({ op: 'close' });
  } finally {
    personal.kill('SIGTERM');
    if (personal.exitCode === null) await once(personal, 'exit');
  }
});
