import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { lstat, chmod, unlink } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { chromium } from 'playwright';

const MAX_BODY = 25 * 1024;
const MAX_HTML = 256 * 1024;
const MAX_RESPONSE = 32 * 1024;
const MAX_TEXT = 8 * 1024;
const MAX_REFS = 80;
const uid = process.getuid?.();

// An exact, single header is required for trusted local personal workers.
export function matchesWorkerInstance(expected, observed) {
  return Array.isArray(observed) && observed.length === 1 && observed[0] === expected;
}

export function validateStartUrl(value) {
  let url;
  try { url = new URL(value); } catch { throw new Error('invalid fixed start URL'); }
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password || url.search || url.hash) throw new Error('invalid fixed start URL');
  return { href: url.href, origin: url.origin };
}

function truncateUtf8(text, limit) {
  let out = '';
  for (const char of text) { if (Buffer.byteLength(out + char) > limit) break; out += char; }
  return out;
}

function capPayload(payload) {
  if (typeof payload.text === 'string') payload = { ...payload, text: truncateUtf8(payload.text, MAX_TEXT) };
  const json = JSON.stringify(payload);
  if (Buffer.byteLength(json) <= MAX_RESPONSE) return payload;
  let text = typeof payload.text === 'string' ? payload.text : '';
  let refs = Array.isArray(payload.refs) ? [...payload.refs] : [];
  while (refs.length && Buffer.byteLength(JSON.stringify({ ...payload, text, refs })) > MAX_RESPONSE) refs.pop();
  while (Buffer.byteLength(JSON.stringify({ ...payload, text, refs })) > MAX_RESPONSE && text.length) text = text.slice(0, Math.floor(text.length * 0.75));
  return { ...payload, text, refs };
}

export async function createWorker({ socketPath = process.env.BROWSER_WORKER_SOCKET, startUrl = process.env.BROWSER_START_URL, personal = process.env.BROWSER_PERSONAL === '1' } = {}) {
  if (!socketPath || personal === Boolean(startUrl)) throw new Error('worker configuration missing');
  socketPath = resolve(socketPath);
  const { href: fixedUrl, origin } = personal ? {} : validateStartUrl(startUrl);
  const maxBody = personal ? 6 * MAX_HTML + 4096 : MAX_BODY;
  let documentBase = null;
  const parent = dirname(socketPath);
  const dir = await lstat(parent);
  if (!dir.isDirectory() || dir.isSymbolicLink() || (uid !== undefined && dir.uid !== uid) || (dir.mode & 0o077)) throw new Error('socket directory must be owner-private');
  try { await lstat(socketPath); throw new Error('socket path already exists'); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }

  let browser = null, context = null, page = null, generation = 0, refs = new Map(), stopping = false, activeRequest = false;
  const ownedSocket = { dev: null, ino: null };
  const dispose = async () => {
    generation++;
    documentBase = null;
    for (const entry of refs.values()) await entry.handle.dispose().catch(() => {});
    refs.clear();
    const b = browser; browser = null; context = null; page = null;
    if (b) await b.close().catch(() => {});
  };
  const snapshot = async () => {
    if (!page || page.isClosed()) throw Object.assign(new Error('no open page'), { status: 409 });
    const handles = await page.locator('a,button,input,textarea,select,[role],[tabindex]').elementHandles();
    const elements = [];
    for (const handle of handles.slice(0, 200)) elements.push(await handle.evaluate(el => {
      const rect = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      if (!el.isConnected || rect.width <= 0 || rect.height <= 0 || style.visibility === 'hidden' || style.display === 'none') return null;
      const tag = el.tagName.toLowerCase();
      const type = (el.getAttribute('type') || '').toLowerCase();
      const sensitive = tag === 'input' && ['password', 'hidden', 'email'].includes(type);
      const aria = el.getAttribute('aria-label') || el.getAttribute('title') || '';
      const label = el.labels?.[0]?.innerText || '';
      const name = (aria || label || (tag === 'input' || tag === 'textarea' ? '' : el.innerText || '')).trim().slice(0, 160);
      const role = el.getAttribute('role') || (tag === 'button' ? 'button' : tag === 'a' ? 'link' : tag === 'textarea' ? 'textbox' : tag === 'input' && !['button','submit','reset','checkbox','radio'].includes(type) ? 'textbox' : '');
      const safe = (tag === 'input' && ['text','search','url','tel'].includes(type || 'text') || tag === 'textarea') && !/(pass|secret|token|auth|credential|email|user(name)?)/i.test(`${el.id} ${el.getAttribute('name') || ''} ${el.getAttribute('autocomplete') || ''}`);
      return { tag, type, role, name, sensitive, safe };
    }).catch(() => null));
    const bodyText = await page.locator('body').innerText({ timeout: 1500 }).catch(() => '');
    for (const entry of refs.values()) await entry.handle.dispose().catch(() => {});
    refs.clear();
    const exposed = [];
    for (let i = 0; i < elements.length; i++) {
      const item = elements[i];
      if (i >= MAX_REFS || !item || item.sensitive || !item.role) { await handles[i]?.dispose().catch(() => {}); continue; }
      const handle = handles[i];
      if (!handle) continue;
      const box = await handle.boundingBox().catch(() => null); if (!box) { await handle.dispose().catch(() => {}); continue; }
      const ref = randomBytes(12).toString('base64url');
      refs.set(ref, { handle, box, generation, identity: { tag: item.tag, type: item.type, role: item.role, name: item.name }, safe: item.safe });
      exposed.push({ ref, role: item.role.slice(0, 32), name: item.name });
    }
    for (let i = 200; i < handles.length; i++) await handles[i].dispose().catch(() => {});
    return capPayload({ text: bodyText, refs: exposed });
  };

  const open = async () => {
    await dispose();
    const thisGeneration = generation;
    browser = await chromium.launch({ headless: true, chromiumSandbox: true, executablePath: process.env.BROWSER_CHROMIUM_PATH || undefined,
      timeout: 15000, args: ['--disable-background-networking', '--disable-component-update', '--no-first-run'] });
    context = await browser.newContext({
      acceptDownloads: false, serviceWorkers: 'block', ignoreHTTPSErrors: false,
      offline: personal, javaScriptEnabled: !personal,
    });
    if (personal) {
      await context.route('**/*', route => route.abort('blockedbyclient'));
      await context.routeWebSocket('**/*', socket => socket.close());
    }
    page = await context.newPage();
    page.setDefaultTimeout(2000); page.setDefaultNavigationTimeout(8000);
    const monitor = (p) => {
      p.on('frameattached', frame => { if (frame !== p.mainFrame()) void dispose(); });
      p.on('popup', async popup => { await popup.close().catch(() => {}); await dispose(); });
      p.on('download', async download => { await download.cancel().catch(() => {}); await dispose(); });
      p.on('dialog', dialog => dialog.dismiss().catch(() => {}));
      p.on('framenavigated', frame => {
        if (frame === p.mainFrame() && frame.url() !== 'about:blank') {
          try { if (new URL(frame.url()).origin !== origin) void dispose(); } catch { void dispose(); }
        }
      });
    };
    monitor(page);
    context.on('page', popup => { if (popup !== page) void popup.close().then(dispose).catch(dispose); });
    if (personal) return { text: '', refs: [] };
    await page.route('**/*', async route => {
      const req = route.request();
      let allowed = false;
      try { const u = new URL(req.url()); allowed = u.protocol === 'https:' && u.origin === origin; } catch {}
      if (!allowed || req.isNavigationRequest() && req.frame() === page.mainFrame() && req.url() !== fixedUrl) {
        await route.abort('blockedbyclient').catch(() => {});
        await dispose();
      } else await route.continue();
    });
    try { await page.goto(fixedUrl, { waitUntil: 'domcontentloaded', timeout: 8000 }); }
    catch { await dispose(); throw Object.assign(new Error('fixed page could not be opened'), { status: 502 }); }
    if (!page || page.isClosed() || generation !== thisGeneration || new URL(page.url()).origin !== origin || page.url() !== fixedUrl) {
      await dispose(); throw Object.assign(new Error('fixed page rejected'), { status: 502 });
    }
    return snapshot();
  };

  const perform = async body => {
    if (!body || typeof body !== 'object' || Array.isArray(body) || typeof body.op !== 'string') throw Object.assign(new Error('invalid request'), { status: 400 });
    if (personal && body.op === 'render') {
      if (Object.keys(body).length !== 3 || typeof body.html !== 'string' || typeof body.base !== 'string'
          || Buffer.byteLength(body.html) > MAX_HTML) throw Object.assign(new Error('invalid document'), { status: 400 });
      if (!page || page.isClosed()) throw Object.assign(new Error('no open page'), { status: 409 });
      documentBase = validateStartUrl(body.base).href;
      generation++;
      // No remote navigation. Apply restrictions before parsing any page content.
      const policy = "default-src 'none'; form-action 'none'; base-uri 'none'; frame-src 'none'";
      const prefix = `<!doctype html><meta http-equiv="Content-Security-Policy" content="${policy}">`;
      try {
        await page.setContent(prefix + body.html, { waitUntil: 'domcontentloaded' });
        return await snapshot();
      } catch (error) { await dispose(); throw error; }
    }
    if (body.op === (personal ? 'open_personal' : 'open')) { if (Object.keys(body).length !== 1) throw Object.assign(new Error('invalid request'), { status: 400 }); return open(); }
    if (body.op === 'close') { if (Object.keys(body).length !== 1) throw Object.assign(new Error('invalid request'), { status: 400 }); await dispose(); return { closed: true }; }
    if (body.op === 'snapshot') { if (Object.keys(body).length !== 1) throw Object.assign(new Error('invalid request'), { status: 400 }); return snapshot(); }
    if (!['click', 'type'].includes(body.op) || Object.keys(body).some(k => !['op', 'ref', ...(body.op === 'type' ? ['text'] : [])].includes(k)) || typeof body.ref !== 'string' || (body.op === 'type' && (typeof body.text !== 'string' || Buffer.byteLength(body.text, 'utf8') > 4096))) throw Object.assign(new Error('invalid request'), { status: 400 });
    const entry = refs.get(body.ref);
    if (!entry || entry.generation !== generation || !page || page.isClosed()) throw Object.assign(new Error('stale or invalid ref'), { status: 409 });
    if (body.op === 'type' && !entry.safe) throw Object.assign(new Error('ref is not a text field'), { status: 400 });
    const current = await entry.handle.evaluate(el => {
      if (!el.isConnected) return null;
      const tag = el.tagName.toLowerCase();
      const type = (el.getAttribute('type') || '').toLowerCase();
      const aria = el.getAttribute('aria-label') || el.getAttribute('title') || '';
      const label = el.labels?.[0]?.innerText || '';
      const name = (aria || label || (tag === 'input' || tag === 'textarea' ? '' : el.innerText || '')).trim().slice(0, 160);
      const role = el.getAttribute('role') || (tag === 'button' ? 'button' : tag === 'a' ? 'link' : tag === 'textarea' ? 'textbox' : tag === 'input' && !['button','submit','reset','checkbox','radio'].includes(type) ? 'textbox' : '');
      const sensitive = tag === 'input' && ['password', 'hidden', 'email'].includes(type);
      const safe = (tag === 'textarea' || tag === 'input' && ['text','search','url','tel'].includes(type || 'text')) && !/(pass|secret|token|auth|credential|email|user(name)?)/i.test(`${el.id} ${el.getAttribute('name') || ''} ${el.getAttribute('autocomplete') || ''}`);
      return { tag, type, role, name, sensitive, safe };
    }).catch(() => null);
    if (!current || current.tag !== entry.identity.tag || current.type !== entry.identity.type || current.role !== entry.identity.role || current.name !== entry.identity.name || current.sensitive || (body.op === 'type' && !current.safe)) {
      refs.delete(body.ref); await entry.handle.dispose().catch(() => {}); throw Object.assign(new Error('ref identity changed'), { status: 409 });
    }
    const box = await entry.handle.boundingBox().catch(() => null);
    if (!box || Math.abs(box.x - entry.box.x) > 1 || Math.abs(box.y - entry.box.y) > 1 || Math.abs(box.width - entry.box.width) > 1 || Math.abs(box.height - entry.box.height) > 1) {
      refs.delete(body.ref); await entry.handle.dispose().catch(() => {}); throw Object.assign(new Error('stale or moved ref'), { status: 409 });
    }
    if (personal && body.op === 'click' && await entry.handle.evaluate(el =>
      el.form && ['submit', 'image'].includes(el.type))) {
      throw Object.assign(new Error('form submission disabled'), { status: 409 });
    }
    if (personal && body.op === 'click' && current.tag === 'a') {
      const href = await entry.handle.getAttribute('href');
      if (!href || !documentBase) throw Object.assign(new Error('invalid link'), { status: 409 });
      // Gateway compares this suggestion with its own approved page URLs.
      return { link: new URL(href, documentBase).href };
    }
    try {
      if (body.op === 'click') await entry.handle.click({ timeout: 1500 });
      else await entry.handle.fill(body.text, { timeout: 1500 });
    } catch { refs.delete(body.ref); await entry.handle.dispose().catch(() => {}); throw Object.assign(new Error('browser action failed'), { status: 409 }); }
    if (!page || page.isClosed()) throw Object.assign(new Error('page closed'), { status: 409 });
    return snapshot();
  };

  // Non-secret process instance marker; only for the trusted private socket.
  const instance = personal ? randomBytes(32).toString('hex') : null;
  const instanceHeader = 'x-soulsteads-worker-instance';
  const server = createServer((req, res) => {
    if (personal && req.method === 'HEAD' && req.url === '/v1/identity') {
      res.writeHead(204, { [instanceHeader]: instance, 'cache-control': 'no-store' }).end();
      return;
    }
    if (req.method !== 'POST' || req.url !== '/v1/control' || (req.headers['content-type'] || '').split(';')[0].trim().toLowerCase() !== 'application/json') {
      res.writeHead(404, { 'content-type': 'application/json' }).end('{"error":"request rejected"}'); return;
    }
    if (personal && (!matchesWorkerInstance(instance, req.headersDistinct[instanceHeader]))) {
      res.writeHead(409, { 'content-type': 'application/json' }).end('{"error":"action rejected"}');
      return;
    }
    let bytes = 0, chunks = [];
    req.on('data', chunk => { bytes += chunk.length; if (bytes > maxBody) { res.writeHead(413, { 'content-type': 'application/json' }).end('{"error":"request too large"}'); req.destroy(); } else chunks.push(chunk); });
    req.on('end', () => {
      if (res.writableEnded) return;
      let body; try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { res.writeHead(400, { 'content-type': 'application/json' }).end('{"error":"invalid request"}'); return; }
      if (req.aborted || res.destroyed || activeRequest) {
        res.writeHead(409, { 'content-type': 'application/json' }).end('{"error":"action rejected"}'); return;
      }
      activeRequest = true;
      perform(body).then(payload => {
        const json = JSON.stringify(capPayload(payload));
        if (Buffer.byteLength(json) > MAX_RESPONSE) throw new Error('response limit exceeded');
        res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(json) }).end(json);
      }).catch(error => {
        if (res.writableEnded || res.destroyed) return;
        const status = Number.isInteger(error.status) ? error.status : 502;
        const json = JSON.stringify({ error: status === 400 ? 'invalid request' : status === 409 ? 'action rejected' : 'browser operation failed' });
        res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(json) }).end(json);
      }).finally(() => { activeRequest = false; });
    });
  });
  await new Promise((resolveListen, reject) => { server.once('error', reject); server.listen(socketPath, resolveListen); });
  await chmod(socketPath, 0o600);
  const st = await lstat(socketPath); ownedSocket.dev = st.dev; ownedSocket.ino = st.ino;
  const stop = async () => {
    if (stopping) return; stopping = true;
    await dispose();
    await new Promise(resolveClose => server.close(() => resolveClose()));
    try { const now = await lstat(socketPath); if (now.dev === ownedSocket.dev && now.ino === ownedSocket.ino && now.isSocket()) await unlink(socketPath); } catch {}
  };
  return { server, stop };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.umask(0o077);
  createWorker().then(worker => {
    const stop = () => { void worker.stop().finally(() => process.exit(0)); };
    process.once('SIGTERM', stop); process.once('SIGINT', stop);
  }).catch(() => { process.stderr.write('browser worker startup failed\n'); process.exit(1); });
}
