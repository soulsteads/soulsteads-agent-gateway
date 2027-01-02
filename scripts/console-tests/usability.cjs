'use strict';
// Exercises the shipped HTML and scripts with synthetic same-origin API
// responses. This is a DOM regression, not browser or server qualification.
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {JSDOM} = require('jsdom');

const root = join(__dirname, '../../src/console');
const platform = join(__dirname, '../../vendor/soulsteads-platform');
const dom = new JSDOM(readFileSync(join(root, 'index.html'), 'utf8'), {
  url: 'https://gateway.example.test/console',
  runScripts: 'outside-only',
  pretendToBeVisual: true,
});
const {window} = dom;
window.structuredClone ??= structuredClone;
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
    case '/v1/decision-model/preview': return json({
      model_changed:true, test_required:true, consent_token:'a'.repeat(32),
      operations:[{agent:'fixture-agent', operation:'send', mode_before:'auto', mode_after:'auto',
        reviewers:[['https://private.example.test/v1/decisions','local']]}]
    });
    case '/v1/decision-model/test': return json({
      passed:true, safe:'clear', pii:'flagged', confidential:'flagged', destructive:'flagged',
      local_first:{passed:true, safe:'clear', pii:'flagged', confidential:'flagged', destructive:'flagged'}
    });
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
    const directory = file === 'config-storage.js' ? platform : root;
    runInContext(readFileSync(join(directory, file), 'utf8'), dom.getInternalVMContext(), {filename:file});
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

  evaluate(`decisionOperations = [{agent:'fixture-agent',operation:'send',base_mode:'auto',mode:'auto',editable:true}];
    loadDecisionDraft({revision:0, agent_reviews:{}, agent_auto:{}, decision_model:{
      endpoint:'https://hosted.example.test/v1/decisions', model:'hosted', thresholds:{pii:25},
      local_first:{endpoint:'https://private.example.test/v1/decisions', model:'local'}
    },route_screening:{send:{local_only:true, pii:'redact', questions:[
      {name:'embargo',instructions:'Under embargo?',threshold_percent:35,action:'approval'}
    ]}}})`);
  $('policy-id').value = 'credentials';
  $('policy-template').value = 'credentials';
  $('policy-bind').click();
  assert.equal(evaluate('collectDecisionDraft().library.policies[0].block_credentials'),true);
  assert.equal(evaluate('collectDecisionDraft().library.bindings[0].route'),'send');
  assert.equal(evaluate('collectDecisionDraft().decision_model.thresholds.pii'),25);
  assert.equal(evaluate('collectDecisionDraft().decision_model.local_first.model'),'local');
  assert.equal($('decision-scan').value,'redact');
  assert.equal($('decision-questions').querySelector('select').value,'approval');
  $('decision-preview').click();
  await settle();
  assert.match($('decision-impact').textContent,/private\.example\.test/);
  assert.doesNotMatch($('decision-impact').textContent,/hosted\.example\.test/);
  $('decision-test').click();
  await settle();
  assert.equal($('decision-apply').disabled,true);
  $('decision-consent').click();
  assert.equal($('decision-apply').disabled,false);
  $('decision-local-only').click();
  assert.equal($('decision-apply').disabled,true);
  assert.equal($('decision-consent').checked,false);
  assert.equal(evaluate('collectDecisionDraft().route_screening.send.local_only'),false);
  evaluate('resetDecisionSettings()');

  window.fixtureBrowserPolicy = {
    mode:'personal', site_id:'review', scope:'review@fixture',
    action_review:{task:'Research only <b>no purchase</b>', reviewer:{
      model:'local-actions',endpoint:'http://127.0.0.1:8090/v1/decisions',threshold_percent:60}},
    page_review:{model:'local-pages',endpoint:'http://127.0.0.1:8090/v1/decisions',threshold_percent:45,read_only_percent:30},
    pages:{guide:'https://example.test/guide'}, follow:{}, search:null,
    publish:{announce:{destination:'https://example.test/announce', request:{message:['Released']},
      response:{ok:[true], status:['fixture-response-value']}}},
    autofill:{status:{destination:'https://example.test/status',
      response:{account:{object:{name:['fixture-private-value'], active:[true]}},
        results:{array:{items:{object:{count:[1], label:['fixture-private-label']}}, max_items:3}}}}}
  };
  const browserReview = evaluate('browserPolicy(window.fixtureBrowserPolicy)');
  assert.match(browserReview.textContent, /Research only <b>no purchase<\/b>/);
  assert.equal(browserReview.querySelector('b'), null);
  assert.match(browserReview.textContent, /local-actions .* block at 60%/);
  assert.match(browserReview.textContent, /local-pages .* block at 45%/);
  assert.match(browserReview.textContent, /Read-only at 30%Only snapshot and close/);
  assert.match(browserReview.textContent, /typed text, destinations, searches/);
  assert.match(browserReview.textContent, /Publishing response scope/);
  assert.match(browserReview.textContent, /Vault response scope/);
  assert.match(browserReview.textContent, /"ok":"boolean"/);
  assert.match(browserReview.textContent, /"status":"string"/);
  assert.match(browserReview.textContent, /"account":\{"name":"string","active":"boolean"\}/);
  assert.match(browserReview.textContent, /"max_items":3/);
  assert.match(browserReview.textContent, /"count":"number"/);
  assert.doesNotMatch(browserReview.textContent, /fixture-response-value|fixture-private-value|fixture-private-label/);
  assert.match(browserReview.textContent, /Released/);

  window.fixtureBrowserPolicy.disabled = ['publish:announce','autofill:status'];
  const restricted = evaluate('browserPolicy(window.fixtureBrowserPolicy)');
  assert.doesNotMatch(restricted.textContent, /Released|Vault response scope/);
  assert.match(restricted.textContent, /Publish · announceDisabled/);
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
