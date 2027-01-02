const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const {readFile, writeFile, mkdir, mkdtemp, rm} = require('node:fs/promises');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {tmpdir} = require('node:os');
const {join, resolve} = require('node:path');
const http = require('node:http');
const {DatabaseSync} = require('node:sqlite');

const gateway = resolve(process.argv[2] ?? 'target/debug/soulsteads-agent-gateway');
const issuer = 'https://fixture-idp.test/tenant';
let admin, agent;
const password = 'fixture-local-owner-password';
const key = 'fixture-admin-key-that-has-more-than-32-bytes';
const trustedProxy = http.createServer((incoming, outgoing) => {
  const subject = incoming.headers.cookie?.match(/test-subject=([-a-z]+)/)?.[1];
  if (!subject) { outgoing.writeHead(401).end(); return; }
  const headers = {...incoming.headers};
  for (const suffix of ['key', 'issuer', 'subject']) delete headers['x-soulsteads-sso-' + suffix];
  if (incoming.url === '/v1/auth/sso') Object.assign(headers, {
    'x-soulsteads-sso-key': 'fixture-proxy-key-that-has-more-than-32-bytes',
    'x-soulsteads-sso-issuer': issuer,
    'x-soulsteads-sso-subject': subject,
  });
  const request = http.request(admin + incoming.url, {method: incoming.method, headers}, response => {
    outgoing.writeHead(response.statusCode, response.headers);
    response.pipe(outgoing);
  });
  request.on('error', () => {
    if (!outgoing.headersSent) outgoing.writeHead(502);
    outgoing.end();
  });
  incoming.pipe(request);
});
const confirm = p => p.once('dialog', dialog => dialog.accept());
const waitStatus = (p, id, message) => p.locator('#' + id).filter({hasText: message}).waitFor();
async function nav(p, name) {
  const disclosure = p.locator('#nav-toggle');
  if (await disclosure.isVisible() && await disclosure.getAttribute('aria-expanded') === 'false') await disclosure.click();
  await p.getByRole('navigation').getByRole('link', {name, exact: true}).click();
}

async function axe(page, title) {
  const source = await readFile(require.resolve('axe-core/axe.min.js'), 'utf8');
  const violations = await page.evaluate(async source => {
    (0,eval)(source);
    return (await axe.run()).violations.map(item => ({id: item.id, nodes: item.nodes.map(n => n.target)}));
  }, source);
  assert.deepEqual(violations, [], title);
}

function launchGateway(fixture) {
  const env = {
    ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('GATEWAY_'))),
    GATEWAY_ADMIN_BIND: '127.0.0.1:0',
    GATEWAY_AGENT_BIND: '127.0.0.1:0',
    GATEWAY_OPERATOR_DB: join(fixture, 'operator.sqlite'),
    GATEWAY_ADMIN_KEY: key,
    GATEWAY_OPENBAO_TOKEN: 'synthetic-console-fixture',
    GATEWAY_OPERATOR_SSO_KEY: 'fixture-proxy-key-that-has-more-than-32-bytes',
    GATEWAY_OPERATOR_SSO_CONFIG: join(fixture, 'sso.json'),
    RUST_LOG: 'info',
  };
  const child = spawn(gateway, [join(fixture, 'gateway.json')], {env, stdio: ['ignore', 'pipe', 'pipe']});
  let log = '';
  const ready = new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Gateway startup timed out.\n' + log)), 8000);
    const append = chunk => {
      log += chunk.toString();
      const addresses = log.replace(/\u001b\[[0-9;]*m/g, '').match(/admin=(127\.0\.0\.1:\d+).*?agent=(127\.0\.0\.1:\d+)/);
      if (!addresses) return;
      clearTimeout(timeout);
      [admin, agent] = addresses.slice(1).map(addr => 'http://' + addr);
      resolve();
    };
    child.stdout.on('data', append);
    child.stderr.on('data', append);
    child.once('error', error => { clearTimeout(timeout); reject(error); });
    child.once('exit', code => {
      clearTimeout(timeout);
      reject(new Error(`Gateway exited with code ${code}.\n${log}`));
    });
  });
  return {child, ready};
}

async function stopGateway(process) {
  if (!process || process.exitCode !== null || process.signalCode !== null || !process.pid) return;
  const exited = once(process, 'exit');
  process.kill('SIGTERM');
  await exited;
}

(async () => {
  const fixture = await mkdtemp(join(tmpdir(), 'soulsteads-console-test-'));
  const artifacts = process.argv[3] ? resolve(process.argv[3]) : await mkdtemp(join(tmpdir(), 'soulsteads-console-screenshots-'));
  let running;
  let browser;
  try {
    await mkdir(artifacts, {recursive:true});
    await writeFile(join(fixture, 'gateway.json'), JSON.stringify({
      openbao: {address:'https://127.0.0.1:1', mount:'secret'},
      connections: {google:{client_id:'fixture-mail', client_secret:{path:'connector-clients/google',field:'secret'},
        redirect_uri:'https://console.example.test/console/connections/callback'}},
      decision_model: {endpoint:'http://127.0.0.1:1/v1/chat/completions', model:'fixture-classifier'},
      agent_reviews: {'browser-worker':{lookup:{deny_on:['confidential']}}},
      plugins: {'fixture-verdict':{socket:join(fixture, 'plugin.sock')}},
      routes: {
        lookup: {
          method:'GET',
          url:'https://example.com/v1/items',
          data_policy:{response:{ok:[true]}},
          plugins:{response:['fixture-verdict']}
        },
        update: {method:'POST', url:'https://example.com/v1/items'},
        'read-inbox': {method:'POST', url:'https://gmail.googleapis.com/gmail/v1/users/me/messages',
          approval:'off', connection_operation:'gmail_inbox_metadata'},
      },
      agents: {'browser-worker':['lookup','update','read-inbox']},
    }));
    await writeFile(join(fixture, 'sso.json'), JSON.stringify({issuer, subjects:{'sso-viewer-test':'viewer'}}), {mode:0o600});
    running = launchGateway(fixture);
    await running.ready;
    trustedProxy.listen(0, '127.0.0.1');
    await once(trustedProxy, 'listening');
    browser = await chromium.launch({
      executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE,
      args: ['--no-sandbox']
    });
    const page = await browser.newPage({viewport:{width:1365,height:900}, acceptDownloads:true});
    page.setDefaultTimeout(8000);
    const pageErrors = [];
    page.on('pageerror', error => pageErrors.push(error.message));
    await page.goto(admin + '/console');
    await page.getByRole('button', {name:'Create account',exact:true}).waitFor();
    await page.getByText('Where to find the enrollment code',{exact:true}).click();
    await page.getByText('/etc/soulsteads/gateway/bootstrap-key',{exact:true}).waitFor();
    await axe(page, 'first-time setup');
    await page.screenshot({path:join(artifacts, 'console-setup.png'), fullPage:true});
    await page.locator('#auth-panel').getByLabel('Username').fill('local-owner');
    await page.locator('#auth-panel').getByLabel('Password', {exact:true}).fill(password);
    await page.getByLabel('One-time enrollment code').fill('disposable-wrong-enrollment-code');
    await page.getByRole('button', {name:'Create account',exact:true}).click();
    await waitStatus(page, 'notice', 'Enter the one-time enrollment code from the Gateway host');
    assert(await page.getByLabel('One-time enrollment code').evaluate(input => input === document.activeElement));
    await page.locator('#auth-panel').getByLabel('Password', {exact:true}).fill(password);
    await page.getByLabel('One-time enrollment code').fill(key);
    await page.getByRole('button', {name:'Create account',exact:true}).click();
    await waitStatus(page, 'notice', 'Owner account created.');
    const dashboardLink = page.getByRole('navigation').getByRole('link',{name:'Dashboard',exact:true});
    await dashboardLink.waitFor();
    assert.equal(await dashboardLink.getAttribute('aria-current'), 'location');
    assert.equal(new URL(page.url()).hash, '');
    const initialHistoryLength = await page.evaluate(() => history.length);
    await nav(page, 'Dashboard');
    await nav(page, 'Dashboard');
    assert.equal(await page.evaluate(() => history.length), initialHistoryLength,
      'Reselecting the default Dashboard must not add a history entry');
    const dashboardUrl = page.url();
    await nav(page, 'Effective routes');
    await page.goBack();
    await page.waitForURL(dashboardUrl);
    assert.equal(await dashboardLink.getAttribute('aria-current'), 'location');
    await page.goForward();
    await page.waitForURL('**/console#routes');
    assert.equal(await page.getByRole('navigation').getByRole('link',{name:'Effective routes',exact:true}).getAttribute('aria-current'), 'location');
    await nav(page, 'Audit log');
    await page.goBack();
    await page.waitForURL('**/console#routes');
    assert.equal(await page.getByRole('navigation').getByRole('link',{name:'Effective routes',exact:true}).getAttribute('aria-current'), 'location');
    await page.goForward();
    await page.waitForURL('**/console#audit');
    assert.equal(await page.getByRole('navigation').getByRole('link',{name:'Audit log',exact:true}).getAttribute('aria-current'), 'location');
    await page.goBack();
    await page.waitForURL('**/console#routes');
    const skip = page.getByRole('link', {name:'Skip to content',exact:true});
    await skip.focus();
    await skip.press('Enter');
    await page.locator('main#main:focus').waitFor();
    await nav(page, 'Audit log');
    await page.goBack();
    await page.waitForURL(/\/console#(?:routes|main)$/);
    assert.equal(await page.getByRole('navigation').getByRole('link',{name:'Effective routes',exact:true}).getAttribute('aria-current'), 'location', 'Back after Skip to content must restore the previous section');
    await page.waitForURL('**/console#routes');
    await page.locator('#routes h2:focus').waitFor();
    const operations = page.getByRole('list', {name:'Effective operations'});
    await operations.getByText('update', {exact:true}).waitFor();
    await operations.getByText('Model review required', {exact:true}).waitFor();
    await page.getByRole('button', {name:/^Human approval/}).click();
    assert.equal(await operations.getByText('lookup', {exact:true}).count(),0);
    await operations.getByText('update', {exact:true}).waitFor();
    await page.getByRole('button', {name:/^All operations/}).click();
    const search = page.getByRole('searchbox', {name:'Find an operation'});
    await search.fill('lookup');
    assert.equal(await operations.getByText('update', {exact:true}).count(),0);
    await operations.getByText('lookup', {exact:true}).waitFor();
    await search.clear();
    await page.getByText('Configured route controls', {exact:true}).click();
    await page.getByText('Response plugins · fixture-verdict', {exact:true}).waitFor();
    await axe(page, 'desktop effective routes');
    await page.mouse.move(2, 2);
    await page.screenshot({path:join(artifacts, 'console-desktop.png')});

    await nav(page, 'Agent browsers');
    await page.getByText('No browser access requests.').waitFor();
    const grant = {workload:'browser-worker', fingerprint:'ac'.repeat(32), site_id:'research',
      scope:'research@fixture', revision:1, state:'pending', expires_at:Math.floor(Date.now()/1000)+900};
    let disabled = [];
    let policyScope = grant.scope;
    await page.route('**/v1/browser/policies/browser-worker', route => {
      assert.equal(route.request().method(), 'PUT');
      const edit = route.request().postDataJSON();
      assert.deepEqual(edit, {scope:policyScope,disabled:['publish:announce']});
      disabled = edit.disabled;
      policyScope += '@1';
      return route.fulfill({status:204});
    });
    await page.route('**/v1/browser/policies', route => route.fulfill({json:{'browser-worker':{
      site_id:'research', scope:policyScope, disabled, mode:'personal', pages:{guide:'https://docs.example.com/guide'}, follow:{articles:'https://docs.example.com/articles/'},
      search:{url:'https://docs.example.com/search', parameter:'q', query_pattern:'release notes|roadmap'},
      publish:{announce:{authentication:'Bearer token', vault_binding:'fixture', destination:'https://news.example.com/updates', request:{message:['Released']}, response:{ok:[true], label:['fixture-private-publication-value']}}},
      autofill:{status:{destination:'https://docs.example.com/status', response:{account:{object:{name:['fixture-private-read-value']}}}}}
    }}}));
    const stale = {...grant, fingerprint:'ef'.repeat(32), scope:'research@previous', state:'active'};
    await page.route('**/v1/browser/access', route => route.fulfill({json:[grant, stale]}));
    await page.route('**/v1/browser/access/*', route => {
      const {decision, revision} = route.request().postDataJSON();
      assert.equal(revision,grant.revision++);
      assert.equal(route.request().url(), admin + '/v1/browser/access/' + grant.fingerprint);
      grant.state = decision === 'approve' ? 'active' : 'revoked';
      return route.fulfill({json:grant});
    });
    await page.locator('#browser-refresh').click();
    await page.getByText('Policy changed',{exact:true}).waitFor();
    assert.match(await page.locator('#browser-counts').innerText(), /0\s*Active grants/);
    await page.getByText('Review request',{exact:true}).click();
    const approveBrowser = page.getByRole('button',{name:'Approve for 1 hour'});
    assert(await approveBrowser.isDisabled());
    await page.locator('#browser-grants').getByText('{"message":["Released"]}').waitFor();
    const activeReview = page.locator('#browser-grants li').filter({hasText:'pending'});
    await activeReview.getByText('Publishing response scope',{exact:true}).waitFor();
    await activeReview.getByText('{"ok":"boolean","label":"string"}',{exact:true}).waitFor();
    await activeReview.getByText('Vault response scope',{exact:true}).waitFor();
    await activeReview.getByText('{"account":{"name":"string"}}',{exact:true}).waitFor();
    assert.doesNotMatch(await activeReview.innerText(),/fixture-private-publication-value|fixture-private-read-value/);
    await axe(page, 'browser access review');
    await page.screenshot({path:join(artifacts, 'console-browsers.png'), fullPage:true});
    await page.setViewportSize({width:360,height:800});
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.getByLabel(/I verified the certificate/).check();
    await approveBrowser.click();
    await waitStatus(page, 'browser-status', 'Access approved');
    await page.locator('#browser-grants li').filter({hasText:'active'}).getByText('View access',{exact:true}).click();
    confirm(page);
    await page.getByRole('button',{name:'Revoke access',exact:true}).click();
    await waitStatus(page, 'browser-status', 'Access removed');
    await page.setViewportSize({width:1365,height:900});
    const editor = page.locator('#browser-policies');
    await editor.getByText(/Edit permissions/).click();
    const publishing = editor.getByRole('checkbox',{name:'Publish · announce'});
    const save = editor.getByRole('button',{name:'Save permissions'});
    assert(await save.isDisabled());
    await publishing.uncheck();
    assert(await save.isEnabled());
    assert.match(await editor.innerText(), /Vault · Bearer token/);
    await axe(page, 'browser policy editor');
    await page.screenshot({path:join(artifacts, 'console-browser-editor.png'), fullPage:true});
    await page.setViewportSize({width:360,height:800});
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    confirm(page);
    await save.click();
    await waitStatus(page, 'browser-status', 'Permissions saved');
    await editor.getByText(/Edit permissions/).click();
    assert(!(await publishing.isChecked()));
    assert(await save.isDisabled());
    await page.setViewportSize({width:1365,height:900});
    await page.unroute('**/v1/browser/policies/browser-worker');
    await page.unroute('**/v1/browser/policies');
    await page.unroute('**/v1/browser/access');
    await page.unroute('**/v1/browser/access/*');

    await nav(page, 'Workload keys');
    await page.getByRole('checkbox', {name: 'update · approval required', exact: true}).check();
    await page.getByRole('button',{name:'Issue key'}).click();
    const keyField = page.getByLabel('New workload key');
    await keyField.waitFor();
    const workloadKey = await keyField.inputValue();
    assert.match(workloadKey, /^agk_/);
    await nav(page, 'Approvals');
    const queued = await page.request.post(agent + '/v1/proxy/update', {
      data:{fixture:'approval-marker'}, headers:{Authorization:'Bearer ' + workloadKey},
    });
    assert.equal(queued.status(), 428);
    await page.getByRole('button',{name:'Refresh inventory'}).click();
    const inspectButton = page.getByRole('button',{name:'Inspect'});
    await inspectButton.focus();
    await page.keyboard.press('Enter');
    await page.getByRole('heading',{name:'Request 1 preview',exact:true}).waitFor();
    assert.equal(await page.evaluate(() => document.activeElement.id), 'detail-title');
    await page.getByLabel('Exact request').filter({hasText:'approval-marker'}).waitFor();
    confirm(page);
    await page.getByRole('button',{name:'Approve once'}).click();
    await waitStatus(page, 'notice', 'Approved for one use');
    await page.getByText(/Approved, awaiting use/).waitFor();

    await nav(page, 'Request policy');
    await page.getByLabel('Default policy').selectOption('denylist');
    await page.getByRole('button',{name:'Add rule',exact:true}).click();
    await page.getByLabel('Action').selectOption('deny');
    await page.getByLabel('Path regex').fill('(');
    const validate = page.getByRole('button',{name:'Validate draft'});
    await validate.click();
    await waitStatus(page, 'rules-status', 'invalid or over-complex regex');
    assert(await page.getByRole('button',{name:'Apply policy'}).isDisabled());
    await page.getByLabel('Path regex').fill('/v1/items');
    await page.getByLabel('HTTP methods').fill('POST');
    await page.setViewportSize({width:320,height:800});
    await page.evaluate(() => scrollTo(0, 0));
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    await axe(page, '320px owner policy editor');
    await page.screenshot({path:join(artifacts, 'console-policy-mobile.png'), fullPage:true});
    await page.setViewportSize({width:1365,height:900});
    await validate.click();
    await waitStatus(page, 'rules-status', 'Draft validated');
    await page.getByText('Blocked by request rules', {exact:true}).waitFor();
    confirm(page);
    await page.getByRole('button',{name:'Apply policy'}).click();
    await waitStatus(page, 'rules-status', 'Policy applied as revision 1.');
    const denied = await page.request.post(agent + '/v1/proxy/update', {
      data:{fixture:'approval-marker'}, headers:{Authorization:'Bearer ' + workloadKey},
    });
    assert.equal(denied.status(), 403);
    await nav(page, 'Effective routes');
    await operations.getByText('Blocked by agent or request policy',{exact:true}).waitFor();
    await nav(page, 'Request policy');
    const history = page.locator('#policy-history');
    await history.getByText('Revision history',{exact:true}).click();
    await history.getByLabel('Previous revision').selectOption('0');
    await history.getByRole('button',{name:'Load for rollback'}).click();
    await waitStatus(page, 'rules-status', 'Rollback draft for revision 0.');
    await validate.click();
    await waitStatus(page, 'rules-status', 'Draft validated');
    confirm(page);
    await page.getByRole('button',{name:'Apply rollback'}).click();
    await waitStatus(page,'rules-status','Revision 0 restored as revision 2.');
    await nav(page, 'Workload keys');
    await page.getByText('Emergency identity suspension', {exact:true}).click();
    const workloadIdentity = page.locator('#identity-list').getByRole('listitem').filter({hasText:'browser-worker'});
    confirm(page);
    await workloadIdentity.getByRole('button', {name:'Suspend', exact:true}).click();
    await waitStatus(page, 'notice', 'Identity suspended.');
    await page.locator('#key-list').getByText(/Issued by local-owner · Suspended/).waitFor();
    assert.equal((await page.request.post(agent + '/v1/proxy/update', {
      data:{fixture:'approval-marker'}, headers:{Authorization:'Bearer ' + workloadKey},
    })).status(), 403);
    confirm(page);
    await workloadIdentity.getByRole('button', {name:'Resume', exact:true}).click();
    await waitStatus(page, 'notice', 'Identity resumed.');

    await nav(page, 'Audit log');
    await page.getByRole('button',{name:'Reload events'}).click();
    await page.getByText(/POST \/v1\/rules\/rollback/).first().waitFor();
    const downloadPending = page.waitForEvent('download');
    await page.getByRole('button',{name:'Export JSON Lines'}).click();
    const download = await downloadPending;
    const records = (await readFile(await download.path(), 'utf8')).trim().split('\n').map(JSON.parse);
    assert(records.some(record => record.action.includes('/rollback/') && record.status === 200));
    assert(!JSON.stringify(records).includes('approval-marker'));
    assert(!JSON.stringify(records).includes(workloadKey));

    await nav(page, 'Providers');
    await page.getByText('No configured connections.').first().waitFor();
    const db = new DatabaseSync(join(fixture, 'operator.sqlite'));
    try {
      // Already-consented identity in a private fixture; the editor must not contact the provider.
      db.prepare('INSERT INTO connections VALUES (?,?,?,?,?,?,1)').run('abcdefghijklmnopqrstuv', 'local-owner',
        'https://accounts.google.com', 'fixture-subject', 'fixture@example.test', 'https://www.googleapis.com/auth/gmail.metadata');
      await nav(page, 'Connections');
      await page.getByRole('button',{name:'Refresh connections'}).click();
      await page.getByText('Configure access',{exact:true}).click();
      await page.getByText('List inbox metadata',{exact:true}).waitFor();
      await page.getByText(/No message bodies, attachments, or sending/).waitFor();
      await page.getByRole('button',{name:'Preview grant'}).click();
      await page.getByText('Off → Configured',{exact:true}).waitFor();
      const grantCount = db.prepare('SELECT COUNT(*) AS total FROM connection_grants');
      assert.equal(grantCount.get().total, 0, 'preview does not save');
      await page.setViewportSize({width:320,height:800});
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
      await axe(page, '320px connected account policy editor');
      await page.screenshot({path:join(artifacts, 'console-service-policy.png'), fullPage:true});
      await page.setViewportSize({width:1365,height:900});
      await page.getByRole('button',{name:'Apply change'}).click();
      await waitStatus(page, 'connection-status', 'Access granted to browser-worker.');
      assert.equal(grantCount.get().total, 1);
      await nav(page, 'Dashboard');
      const inboxRule = page.locator('#dashboard-content').getByText('read-inbox', {exact:true});
      await inboxRule.click();
      await page.getByText('1 saved connection grant', {exact:true}).waitFor();
      await page.getByRole('button', {name:'Manage in Connections'}).click();
      await page.getByRole('heading', {name:'Connections', exact:true}).waitFor();
      const inventoryUrl = admin + '/v1/connections';
      await page.route(inventoryUrl, route => route.abort());
      try {
        const failedRead = page.waitForEvent('requestfailed', {predicate: req => req.url() === inventoryUrl});
        await page.getByRole('button',{name:'Refresh connections'}).click();
        await failedRead;
        await nav(page, 'Dashboard');
        await page.getByText('Saved connection grants unavailable', {exact:true}).waitFor();
        assert.equal(await page.getByText('No saved connection grants', {exact:true}).count(), 0);
        await page.getByRole('button', {name:'Manage in Connections'}).click();
      } finally {
        await page.unroute(inventoryUrl);
      }
      await page.getByRole('button',{name:'Refresh connections'}).click();
      await waitStatus(page, 'connection-status', 'Connected accounts refreshed.');
      await page.getByText('Configure access',{exact:true}).click();
      await page.getByRole('button',{name:'Preview removal'}).click();
      await page.getByText('Configured → Off',{exact:true}).waitFor();
      await page.getByRole('button',{name:'Apply change'}).click();
      await waitStatus(page, 'connection-status', 'Access removed from browser-worker.');
      assert.equal(grantCount.get().total, 0);
      await nav(page, 'Dashboard');
      await page.getByText('No saved connection grants', {exact:true}).waitFor();
    } finally {
      db.close();
    }
    await nav(page, 'Users');
    await page.locator('#users').getByText('local-owner',{exact:true}).waitFor();
    await page.locator('#user-form').getByLabel('Username').fill('fixture-reviewer');
    await page.locator('#user-form').getByLabel('Password').fill('fixture-reviewer-password');
    await page.locator('#user-form').getByLabel('Role').selectOption('operator');
    await page.getByRole('button',{name:'Add user'}).click();
    await waitStatus(page, 'notice', 'User added.');
    await page.locator('#users').getByText('fixture-reviewer',{exact:true}).waitFor();
    const reviewer = await browser.newPage({viewport:{width:320,height:800}});
    try {
      reviewer.setDefaultTimeout(8000);
      const previous = 'fixture-reviewer-password';
      const next = 'é'.repeat(6); // Exactly 12 UTF-8 bytes, fewer than 12 code units.
      const signIn = async password => {
        const panel = reviewer.locator('#auth-panel');
        await panel.getByLabel('Username').fill('fixture-reviewer');
        await panel.getByLabel('Password', {exact:true}).fill(password);
        await panel.getByRole('button', {name:'Sign in', exact:true}).click();
      };
      await reviewer.goto(admin + '/console');
      const changeControl = reviewer.getByRole('button', {name:'Change password', exact:true});
      assert.equal(await changeControl.count(), 0, 'unavailable while signed out');
      await signIn(previous);
      await reviewer.getByText('fixture-reviewer · operator', {exact:true}).waitFor();
      await changeControl.click();
      assert(await reviewer.locator('[data-section=browsers]').isHidden());
      const dialog = reviewer.getByRole('dialog', {name:'Change password'});
      await dialog.getByText(/ends all your Gateway sessions/).waitFor();
      await axe(reviewer, '320px change password dialog');
      const submit = dialog.getByRole('button', {name:'Change password', exact:true});
      let mutations = 0;
      reviewer.on('request', request => {
        if (request.url() === admin + '/v1/auth/password' && request.method() === 'POST') mutations++;
      });
      const fill = async (current, confirmation) => {
        await dialog.getByLabel('Current password', {exact:true}).fill(current);
        await dialog.getByLabel('New password', {exact:true}).fill(next);
        await dialog.getByLabel('Confirm new password', {exact:true}).fill(confirmation);
      };
      await fill(previous, 'fixture-mismatched-confirmation');
      await submit.click();
      await dialog.getByRole('status').filter({hasText:'New passwords do not match.'}).waitFor();
      assert.equal(mutations, 0);
      await fill('fixture-wrong-current-password', next);
      await submit.click();
      await dialog.getByRole('status').filter({hasText:'Current password was not accepted'}).waitFor();
      assert.equal(mutations, 1);
      assert.equal(await dialog.getByLabel('Current password', {exact:true}).inputValue(), '');
      await fill(previous, next);
      await submit.click();
      await waitStatus(reviewer, 'notice', 'Password changed. Sign in again.');
      assert.equal(mutations, 2);
      assert.equal(await dialog.count(), 0);
      assert.equal(await changeControl.count(), 0);
      await signIn(previous);
      await waitStatus(reviewer, 'notice', 'Credentials were not accepted.');
      await signIn(next);
      await reviewer.getByText('fixture-reviewer · operator', {exact:true}).waitFor();
      await changeControl.waitFor();

      // A 2xx other than the documented 204 does not confirm the change.
      const changeUrl = admin + '/v1/auth/password';
      await reviewer.route(changeUrl, route => route.fulfill({status:200, body:'Unexpected response'}), {times:1});
      await changeControl.click();
      await fill(next, next);
      await submit.click();
      await waitStatus(reviewer, 'notice', 'The Gateway did not confirm the password change.');
      await signIn(next);
      await reviewer.getByText('fixture-reviewer · operator', {exact:true}).waitFor();

      // Stall just this test request and shorten the real browser deadline.
      await reviewer.evaluate(() => {
        const timeout = AbortSignal.timeout.bind(AbortSignal);
        AbortSignal.timeout = ms => timeout(Math.min(1000, ms));
      });
      let release;
      const stalled = new Promise(resolve => { release = resolve; });
      await reviewer.route(changeUrl, async route => {
        await stalled;
        await route.abort().catch(() => {});
      }, {times:1});
      try {
        await changeControl.click();
        await fill(next, next);
        await submit.click();
        await waitStatus(reviewer, 'notice', 'The Gateway did not confirm the password change.');
      } finally {
        release();
      }
    } finally {
      await reviewer.close();
    }
    await nav(page, 'Workload keys');
    confirm(page);
    await page.getByRole('button',{name:'Revoke',exact:true}).click();
    await waitStatus(page, 'notice', 'Workload key revoked.');
    const revoked = await page.request.post(agent + '/v1/proxy/update', {
      data:{fixture:'approval-marker'}, headers:{Authorization:'Bearer ' + workloadKey},
    });
    assert.equal(revoked.status(),401);
    assert.deepEqual(pageErrors, []);

    const direct = await page.request.post(admin + '/v1/auth/sso', {headers:{
      'x-soulsteads-sso-request':'1',
      'x-soulsteads-sso-subject':'sso-viewer-test',
    }});
    assert.equal(direct.status(), 401);
    const proxy = 'http://127.0.0.1:' + trustedProxy.address().port;
    const mobile = await browser.newPage({viewport:{width:360,height:800}, isMobile:true, hasTouch:true});
    mobile.setDefaultTimeout(8000);
    await mobile.context().addCookies([{name:'test-subject',value:'sso-viewer-test',url:proxy}]);
    await mobile.goto(proxy + '/console');
    const ssoResponse = mobile.waitForResponse(response => response.url() === proxy + '/v1/auth/sso');
    await mobile.getByRole('button',{name:'Sign in with SSO'}).click();
    await mobile.getByText('sso:sso-viewer-test · viewer').waitFor();
    assert.equal(await mobile.getByRole('button', {name:'Change password', exact:true}).count(), 0);
    const {token: ssoToken} = await (await ssoResponse).json();
    const ssoChange = await mobile.request.post(proxy + '/v1/auth/password', {
      headers:{Authorization:'Bearer ' + ssoToken},
      data:{current_password:password,new_password:'fixture-sso-replacement'},
    });
    assert.equal(ssoChange.status(), 403);
    await mobile.locator('#dashboard-content').getByText('read-inbox', {exact:true}).click();
    assert.equal(await mobile.getByRole('button', {name:'Manage in Connections'}).count(), 0);
    assert.equal(await mobile.getByText('No saved connection grants', {exact:true}).count(), 0);
    const mobileNav = mobile.locator('#nav-toggle');
    await mobileNav.click();
    const viewerNav = mobile.getByRole('navigation');
    assert.equal(await viewerNav.locator('a[data-section]:visible').count(),3);
    assert(await viewerNav.getByRole('link', {name:'Documentation (opens in a new tab)',exact:true}).isVisible());
    await mobile.getByRole('navigation').getByRole('link', {name:'Dashboard',exact:true}).focus();
    await mobile.keyboard.press('Escape');
    assert.equal(await mobileNav.getAttribute('aria-expanded'),'false');
    assert.equal(await mobile.evaluate(() => document.activeElement.id),'nav-toggle');
    await nav(mobile, 'Effective routes');
    assert.equal(await mobileNav.getAttribute('aria-expanded'),'false');
    assert(await mobile.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    await axe(mobile, 'mobile effective routes');
    await mobile.screenshot({path:join(artifacts, 'console-viewer-mobile.png')});
    await nav(mobile,'Request policy');
    await waitStatus(mobile,'rules-status','Policy revision 2 · read-only.');
    assert(await mobile.getByRole('button',{name:'Apply policy'}).isHidden());
    await axe(mobile, 'mobile viewer policy');
    await mobile.getByRole('button',{name:'Sign out'}).click();
    await waitStatus(mobile, 'notice', 'Signed out');
    await mobile.getByRole('button',{name:'Sign in with SSO'}).waitFor();
    await stopGateway(running.child);
    running = launchGateway(fixture);
    await running.ready;
    const restarted = await browser.newPage();
    restarted.setDefaultTimeout(8000);
    await restarted.goto(admin + '/console');
    await restarted.locator('#auth-panel').getByLabel('Username').fill('local-owner');
    await restarted.locator('#auth-panel').getByLabel('Password', {exact:true}).fill(password);
    await restarted.getByRole('button', {name:'Sign in', exact:true}).click();
    await nav(restarted, 'Request policy');
    await waitStatus(restarted, 'rules-status', 'Policy revision 2.');
    const restoredHistory = restarted.locator('#policy-history');
    await restoredHistory.getByText('Revision history',{exact:true}).click();
    await restoredHistory.getByLabel('Previous revision').locator('option[value="1"]').waitFor({state:'attached'});
    console.log('Browser checks passed for setup/sign-in, approval, key issue/revoke, workload suspension, policy validation/rollback/restart, audit export, connection policy and Rule explorer, provider and user views, trusted SSO assertions, and mobile viewer controls.');
    console.log('Screenshots saved in ' + artifacts);
  } finally {
    await browser?.close();
    trustedProxy.close();
    await stopGateway(running?.child);
    await rm(fixture, {recursive:true, force:true});
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
