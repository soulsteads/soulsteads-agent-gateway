'use strict';
// Synthetic decision-summary regression. No provider, browser, credentials,
// request data, or policy application is involved.
const assert = require('node:assert/strict');
const vm = require('node:vm');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const app = readFileSync(join(__dirname, '../src/console/decision.js'), 'utf8');
const a = app.indexOf('function describeScreening(');
const b = app.indexOf('async function loadDecisionActivity(', a);
assert.ok(a >= 0 && b > a);
const fixture = app.slice(a,b) + `
const base = {local_only:true, questions:[{name:'fixture',instructions:'Synthetic alpha',
  threshold_percent:30,action:'audit',bands:[{threshold_percent:55,action:'approval'},{threshold_percent:85,action:'block'}]}]};
const changed = {local_only:true, questions:[{...base.questions[0],
  bands:[{threshold_percent:60,action:'approval'},{threshold_percent:90,action:'block'}]}]};
assert.match(describeScreening(base), /30% audit.*55% approval.*85% block/);
assert.match(describeScreening(changed), /30% audit.*60% approval.*90% block/);
assert.notEqual(describeScreening(base), describeScreening(changed));
const beforeAfter = describeScreeningChange(base, changed);
assert.match(beforeAfter, /55% approval.*85% block.*→.*60% approval.*90% block/);
assert.doesNotMatch(beforeAfter, /Question instructions changed|Synthetic alpha/);
const edited = {questions:[{...base.questions[0],instructions:'Synthetic beta'}]};
const changedText = describeScreeningChange(base, edited);
assert.match(changedText, /Question instructions changed/);
assert.doesNotMatch(changedText, /Synthetic alpha|Synthetic beta/);
assert.match(describeScreeningChange(base, null), /→ off.*Question instructions changed/);
assert.doesNotMatch(describeScreeningChange(base, base), /Question instructions changed/);
console.log('Decision policy summary fixture passed: all bands and instruction-change marker, no prompt text.');
`;
vm.runInNewContext(fixture, {assert,console});
assert.match(app, /const screening = describeScreeningChange\(item\.screening_before, item\.screening_after\);/);
