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
let release, releaseStaleList;
let listCalls = 0, holdList = false, failList = false, resolutionStatus = 409;
const entries = [{agent:'agent',id:'fixture-id',route:'change',state:'uncertain',status:502}];
w.fetch = async (url, opts) => {
  if (url === '/v1/auth/status') return {ok:true, status:200, json:async () => ({mode:'login'})};
  if (url.startsWith('/v1/operations?')) {
    listCalls++;
    if (failList) return {ok:false,status:503,json:async () => ({error:'fixture refresh unavailable'})};
    const result = {ok:true,status:200,json:async () => ({operations:entries,next_before:null})};
    if (holdList) return new Promise(resolve => { releaseStaleList = () => resolve(result); });
    return result;
  }
  if (url === '/v1/operations/agent/fixture-id/resolution') {
    sends.push(JSON.parse(opts.body));
    return new Promise(resolve => {
      release = () => resolve({ok:resolutionStatus === 204, status:resolutionStatus, json:async () => ({error:'fixture conflict'})});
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
  w.eval(`session={role:'owner'}; $('workspace').hidden=false; $('receipts').hidden=false;`);
  await w.eval('loadReceipts(session)');
  assert.equal(listCalls, 1);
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
  // Start a refresh first, then submit before its old snapshot returns.
  holdList = true;
  const oldLoad = w.eval('loadReceipts(session)');
  await settle();
  assert.equal(listCalls, 2);
  fire(form, 'submit');
  await settle();
  assert.deepEqual(sends, [{applied:true, evidence:'fixture/one'}]);
  for (const id of ['receipts-refresh','receipts-filter','receipts-next']) {
    assert.equal(d.getElementById(id).disabled, true);
  }
  releaseStaleList();
  await oldLoad;
  assert.equal(d.querySelector('#receipts-list form'), form);
  holdList = false;
  // Even a direct call to the loader during a pending resolution can't
  // redraw the same uncertain receipt.
  await w.eval('loadReceipts(session)');
  assert.equal(listCalls, 2);
  assert.equal(d.querySelector('#receipts-list form'), form);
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
  for (const id of ['receipts-refresh','receipts-filter','receipts-next']) {
    assert.equal(d.getElementById(id).disabled, false);
  }
  await w.eval('loadReceipts(session)');
  assert.equal(listCalls, 3);
  const refreshed = d.querySelector('#receipts-list form');
  assert.notEqual(refreshed, form);
  // Success followed by an unavailable inventory is not a failed resolution;
  // the stale form cannot submit another resolution.
  const nextOutcome = refreshed.querySelector('select'), nextEvidence = refreshed.querySelector('input'), nextSave = refreshed.querySelector('button');
  nextOutcome.value = 'Confirmed applied';
  fire(nextOutcome, 'change');
  nextEvidence.value = 'fixture/confirmed';
  fire(nextEvidence,'input');
  resolutionStatus = 204;
  fire(refreshed,'submit');
  await settle();
  assert.equal(sends.length,2);
  failList = true;
  release();
  await settle();
  assert.equal(nextSave.disabled,true);
  assert.match(d.getElementById('receipts-status').textContent,/Resolution recorded\. Refresh receipts/);
  fire(refreshed,'submit');
  await settle();
  assert.equal(sends.length,2);
  assert.equal(d.getElementById('receipts-refresh').disabled,false);
  console.log('Shipped reconciliation DOM: unknown blocked; pending resolution survives stale list and refresh races; stale conflict and acknowledged-write refresh failure require refresh.');
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
}).finally(() => w.close());
