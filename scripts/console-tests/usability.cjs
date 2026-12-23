'use strict';
// Exercises the shipped HTML and scripts with synthetic same-origin API
// responses. This is a DOM regression, not browser or server qualification.
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {JSDOM} = require('jsdom');

const root = join(__dirname, '../../src/console');
const dom = new JSDOM(readFileSync(join(root, 'index.html'), 'utf8'), {
  url: 'https://gateway.example.test/console',
  runScripts: 'outside-only',
  pretendToBeVisual: true,
});
const {window} = dom;
const doc = window.document;
const evaluate = script => window.eval(script);
const $ = id => doc.getElementById(id);
const settle = async () => new Promise(resolve => setImmediate(resolve));
let connections = {providers: {}, connections: []};
let authModeFixture = 'setup';
let loadHistoryCalls = 0;
const auditRequests = [];
let newest = 146;
const event = id => ({id, action: 'fixture', actor: 'owner', status: 200,
  timestamp: 1, resource: 'fixture', request_id: 'id-' + id});
const json = (payload, status = 200) => ({status, ok: status < 300, json: async () => payload});
window.fetch = async (url) => {
  const target = new URL(url, window.location.href);
  switch (target.pathname) {
    case '/v1/auth/status': return json({mode: authModeFixture});
    case '/v1/connections': return json(connections);
    case '/v1/rules/validate': return json({error: 'invalid regex'}, 422);
    case '/v1/rules/history/0':
      loadHistoryCalls++;
      return json({revision: 0, default: null, agents: {}});
    case '/v1/audit': {
      auditRequests.push(target.search);
      assert.equal(target.searchParams.get('order'), 'desc');
      const first = target.searchParams.has('before') ? Number(target.searchParams.get('before')) - 1 : newest;
      const ids = Array.from({length: Math.min(100, first)}, (_, i) => first - i);
      return json({events: ids.map(event), next_after: null, ...(first > 100 ? {next_before: ids.at(-1)} : {})});
    }
    default: throw Error('Unexpected request: ' + target.pathname);
  }
};
(async () => {
  // Evaluate in script-tag order, sharing global lexical bindings as in the
  // embedded console. Keep fixture input separate from source strings.
  for (const tag of doc.querySelectorAll('script[src]')) {
    const file = tag.getAttribute('src').split('/').at(-1);
    const {runInContext} = require('node:vm');
    runInContext(readFileSync(join(root, file), 'utf8'), dom.getInternalVMContext(), {filename:file});
  }
  await settle();
  const authPanel = $('auth-panel');
  const fields = () => [...authPanel.querySelectorAll('form label')].map(label => label.textContent.trim());
  assert.equal(authPanel.querySelector('h2').textContent, 'Create the first owner account');
  assert.equal(authPanel.querySelector('button[type=submit]').textContent, 'Create account');
  assert.deepEqual(fields(), ['One-time enrollment code', 'Username', 'Password']);
  assert.equal(authPanel.querySelector('input').type, 'password');
  assert.equal(authPanel.querySelector('input').value, '');
  assert.equal(authPanel.querySelector('summary').textContent, 'Where to find the enrollment code');
  assert.match(authPanel.textContent, /bootstrap-key file contains the enrollment code/);
  assert.match(authPanel.textContent, /not a login or recovery credential/);
  authModeFixture = 'login';
  await evaluate('showAuth()');
  assert.equal(authPanel.querySelector('h2').textContent, 'Sign in');
  assert.deepEqual(fields(), ['Username', 'Password']);
  assert.equal(authPanel.querySelector('input[autocomplete="current-password"]').type, 'password');
  assert.equal(authPanel.querySelector('input[autocomplete="current-password"]').value, '');
  assert.doesNotMatch(authPanel.textContent, /enrollment code|bootstrap-key/);
  const routes = Array.from({length: 10}, (_, i) => ({
    name: 'operation-' + (i + 1), method:'GET', destination:'https://fixture.example.test/status',
    domain_allowed: true, request_plugins: [], response_plugins: []
  }));
  const agent = {name:'fixture-agent', routes:routes.map(r => r.name), reviewed_routes:[],
    modes:Object.fromEntries(routes.map(r => [r.name, 'auto'])), has_key_capacity:true};
  window.fixtureInventory = {agents:[agent], routes, approvals:[], keys:[], operator_identities:[], policy_revision:1};
  evaluate(`session = {role: 'owner', username: 'owner'};
    $('workspace').hidden = false;
    $('dashboard').hidden = false;
    render(window.fixtureInventory)`);
  assert.equal(doc.querySelector('#dashboard-content').children[1].querySelector('h3').textContent, 'Connect a workload');
  assert.equal(doc.querySelectorAll('.db-rows .db-rule').length, 8);
  $('db-more').focus();
  $('db-more').click();
  assert.equal(doc.querySelectorAll('.db-rows .db-rule').length, 10);
  assert.equal(doc.activeElement, doc.querySelectorAll('.db-rows .db-rule')[8]);

  await evaluate('loadConnectedAccounts(session)');
  const guide = doc.querySelector('#connected-account-list a');
  assert.equal(guide.textContent, 'Set up connected accounts');
  assert.match(guide.href, /\/docs\/connected-accounts\.md$/);
  assert.equal(guide.rel, 'noopener noreferrer');
  assert.match($('connected-account-list').textContent, /Gateway host configuration/);
  connections = {providers:{google:{}}, connections:[]};
  await evaluate('loadConnectedAccounts(session)');
  assert.match($('connected-account-list').textContent, /No connected accounts/);
  assert.equal(doc.querySelector('#connected-account-list a'), null);

  evaluate(`$('rules-admin').hidden = false;
    setDraft({revision:1, default:null, agents:{}});
    renderRules(session)`);
  $('add-agent').click();
  const mode = doc.querySelector('#rule-agents .rule-set select');
  assert.equal(doc.activeElement, mode);
  const addRule = [...$('rule-agents').querySelectorAll('button')].find(b => b.textContent === 'Add rule');
  addRule.click();
  const path = [...$('rule-agents').querySelectorAll('label')].find(l => l.textContent.startsWith('Path regex')).querySelector('input');
  path.value = '(';
  path.dispatchEvent(new window.Event('input', {bubbles:true}));
  $('validate-rules').click();
  await settle();
  assert.equal($('rules-status').textContent, 'invalid regex');
  $('revision').append(new window.Option('Revision 0','0'));
  $('revision').value = '0';
  $('restore').disabled = false;
  let confirms = 0;
  window.confirm = () => { confirms++; return false; };
  $('restore').click();
  await settle();
  assert.equal(confirms,1);
  assert.equal(path.value,'(');
  assert.equal(loadHistoryCalls,0);
  window.confirm = () => { confirms++; return true; };
  $('restore').click();
  await settle();
  assert.equal(loadHistoryCalls,1);
  assert.match($('rules-status').textContent, /Rollback draft for revision 0/);

  window.fixtureInventory.keys = [{agent: agent.name, id:'test', routes:[routes[0].name], expires_in_seconds:3}];
  evaluate('render(window.fixtureInventory)');
  assert.equal($('key-count').textContent, '1 unexpired at refresh');
  assert.match($('key-snapshot').textContent, /snapshot; select Refresh inventory/);
  assert.match($('key-list').textContent, /3s remaining at refresh/);
  window.fixtureInventory.keys = [];
  evaluate('render(window.fixtureInventory)');
  assert.equal($('key-count').textContent,'0 unexpired at refresh');
  assert.match($('key-list').textContent,/No active keys at refresh/);

  await evaluate('loadAudit(session)');
  assert.match($('audit-list').firstElementChild.textContent,/id-146$/);
  assert.equal($('audit-list').children.length,100);
  newest = 147;
  await evaluate('loadAudit(session, true)');
  assert.equal($('audit-list').children.length,146);
  assert.match($('audit-list').lastElementChild.textContent,/id-1$/);
  assert.equal($('audit-next').hidden,true);
  await evaluate('loadAudit(session)');
  assert.match($('audit-list').firstElementChild.textContent,/id-147$/);
  assert.deepEqual(auditRequests,['?order=desc&limit=100','?order=desc&limit=100&before=47','?order=desc&limit=100']);
  console.log('Gateway shipped console DOM usability regressions passed.');
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
}).finally(() => window.close());
