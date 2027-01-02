'use strict';
// Dependency-free synthetic UI fixture. No Gateway, provider, credential,
// browser or approved action is used; API replies are inert in-memory values.
const assert = require('node:assert/strict');
const vm = require('node:vm');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const app = readFileSync(join(__dirname, '../src/console/decision.js'), 'utf8');
const section = (a,b) => {
  const i = app.indexOf(a), j = app.indexOf(b,i);
  assert.ok(i >= 0 && j > i, 'Missing decision UI section');
  return app.slice(i,j);
};
const fixture = `
const nodes = new Map();
const $ = id => {
  if (!nodes.has(id)) nodes.set(id,{checked:false,disabled:true,hidden:true,
    replaceChildren(){},querySelectorAll(){return []},addEventListener(_, fn){this.click=fn}});
  return nodes.get(id);
};
let decisionDraft={}, decisionBusy=false, decisionNeedsReload=false, decisionHistory=[];
let decisionPreviewed=false, decisionTested=false, decisionConsent=null;
const session={role:'owner'}, decisionPath='/v1/decision-model';
let reply;
let feedbackBody, feedbackButton;
const button=(_title, action)=>{feedbackButton=action;return {}};
const api=async(_ctx,_path,opts)=>{if(opts)feedbackBody=JSON.parse(opts.body);return reply}, collectDecisionDraft=()=>decisionDraft;
const list=(_id,records,_empty,render)=>records.map(render);
const modeLabels={auto:'Automatic'}, describeScreening=()=>'', formatDecisionRisks=()=>'', row=()=>({append(){}});
const document={createElement(){return {}}};
` + section('function updateDecisionButtons()', 'function changeDecisionDraft()')
+ section('async function loadDecisionActivity(', "$('decision-refresh-analytics').addEventListener(")
+ section('function decisionAction(task)', 'function collectDecisionDraft()')
+ section("$('decision-preview').addEventListener(", "$('decision-apply').addEventListener(") + `
(async()=>{
  const preview = (test_required=false, consent_token=null) => ({model_changed:true,test_required,consent_token,operations:[]});
  const probe = () => ({passed:true,safe:'clear',pii:'flagged',confidential:'flagged',destructive:'flagged'});
  for (const bad of [
    {...preview(),operations:undefined}, {...preview(),consent_token:42},
    {...preview(),consent_token:undefined}, {...preview(),test_required:true},
    {...preview(),operations:[{agent:'fixture',operation:'read',mode_before:'auto',mode_after:'auto',reviewers:[['missing-model']]}]}
  ]) {
    reply=bad; await $('decision-preview').click();
    assert.equal($('decision-apply').disabled,true);
    assert.equal(decisionPreviewed,false);
    assert.equal(decisionConsent,null);
    assert.equal($('decision-confirmation').hidden,true);
  }
  reply=preview(); await $('decision-preview').click();
  assert.equal($('decision-apply').disabled,false);
  $('decision-enabled').checked=true;
  decisionDraft.decision_model={local_first:{}};
  reply=preview(true,'a'.repeat(32)); await $('decision-preview').click();
  assert.equal($('decision-apply').disabled,true);
  $('decision-consent').checked=true;
  for (const bad of [
    {...probe(),passed:'true',local_first:probe()},
    {...probe(),local_first:undefined},
    {...probe(),local_first:{...probe(),safe:'wrong'}},
    {...probe(),local_first:{...probe(),safe:'flagged'}},
    {...probe(),passed:true,pii:'clear',local_first:probe()}
  ]) {
    reply=bad; await $('decision-test').click();
    assert.equal($('decision-apply').disabled,true);
    assert.equal(decisionTested,false);
  }
  reply={...probe(),local_first:probe()};
  await $('decision-test').click();
  assert.equal($('decision-apply').disabled,false);
  assert.equal(decisionTested,true);
  decisionDraft.library={profiles:[{id:'privacy'}]};
  await $('decision-test').click();
  assert.equal($('decision-apply').disabled,true);
  reply={...probe(),local_first:probe(),specialists:{privacy:probe()}};
  await $('decision-test').click();
  assert.equal($('decision-apply').disabled,false);
  reply={count:0,false_positives:0,samples:[],comparisons:[
    {request_id:'shadow-id',detected:true,candidate:'flagged',false_positive:false},
    {candidate:'skipped'},{candidate:'unavailable'}
  ]};
  await loadDecisionActivity(session);
  assert.match($('decision-stats').textContent,/1 skipped · 1 unavailable/);
  await feedbackButton();
  assert.deepEqual(JSON.parse(JSON.stringify(feedbackBody)),{request_id:'shadow-id',stage:'shadow',false_positive:true});
  console.log('Decision review UI fixture passed: malformed preview/test fail closed, valid local two-stage confirmation enables Apply.');
})()`;
vm.runInNewContext(fixture,{assert,console}).catch(error=>{console.error(error);process.exitCode=1;});
