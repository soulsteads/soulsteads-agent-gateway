'use strict';
// Run with test-only jsdom@26.1.0 on NODE_PATH. Exercises the actual
// embedded scripts against synthetic local responses; no provider access.
const {JSDOM} = require('jsdom');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const path = require('node:path');

const root = path.join(__dirname, '../src/console');
const dom = new JSDOM(fs.readFileSync(path.join(root, 'index.html'), 'utf8'), {
  url: 'https://fixture.test/console', runScripts: 'outside-only', pretendToBeVisual: true
});
const w = dom.window, d = w.document;
const settle = () => new Promise(resolve => setImmediate(resolve));
const sends = [];
let release;
w.fetch = async (url, opts) => {
  if (url === '/v1/auth/status') return {ok:true, status:200, json:async () => ({mode:'login'})};
  if (url === '/v1/operations/agent/fixture-id/resolution') {
    sends.push(JSON.parse(opts.body));
    return new Promise(resolve => {
      release = () => resolve({ok:false, status:409, json:async () => ({error:'fixture conflict'})});
    });
  }
  throw Error('Unexpected request: ' + url);
};
(async () => {
  for (const script of d.querySelectorAll('script[src]')) {
    const local = script.getAttribute('src').split('/').at(-1);
    vm.runInContext(fs.readFileSync(path.join(root, local), 'utf8'), dom.getInternalVMContext());
  }
  await settle();
  w.eval(`session={role:'owner'}; $('workspace').hidden=false; $('receipts').hidden=false;
    $('receipts-list').replaceChildren(receiptItem(session,{agent:'agent',id:'fixture-id',route:'change',state:'uncertain',status:502}))`);
  const form = d.querySelector('#receipts-list form');
  const outcome = form.querySelector('select'), evidence = form.querySelector('input'), save = form.querySelector('button');
  const fire = (el, event) => el.dispatchEvent(new w.Event(event, {bubbles:true,cancelable:true}));
  assert.match(form.textContent, /current state alone may not prove/);
  assert.equal(save.disabled, true);
  evidence.value = 'fixture/one';
  fire(evidence, 'input');
  fire(form, 'submit');
  await settle();
  assert.equal(sends.length, 0);
  assert.equal(save.disabled, true);
  outcome.value = 'Confirmed applied';
  fire(outcome, 'change');
  assert.equal(save.disabled, false);
  fire(form, 'submit');
  await settle();
  assert.deepEqual(sends, [{applied:true, evidence:'fixture/one'}]);
  outcome.value = 'Confirmed no effect';
  fire(outcome, 'change');
  evidence.value = 'fixture/two';
  fire(evidence, 'input');
  assert.equal(save.disabled, true);
  fire(form, 'submit');
  await settle();
  assert.equal(sends.length, 1);
  release();
  await settle();
  assert.equal(save.disabled, true);
  assert.equal(evidence.value, 'fixture/two');
  assert.equal(outcome.value, 'Confirmed no effect');
  assert.match(d.getElementById('receipts-status').textContent, /Refresh receipts/);
  fire(form, 'submit');
  await settle();
  assert.equal(sends.length, 1);
  outcome.value = '';
  fire(outcome, 'change');
  assert.equal(save.disabled, true);
  fire(form, 'submit');
  await settle();
  assert.equal(sends.length, 1);
  console.log('Shipped reconciliation DOM: unknown blocks save, one in-flight request, conflict preserves draft and requires refresh.');
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
}).finally(() => w.close());
