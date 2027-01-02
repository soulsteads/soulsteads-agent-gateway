'use strict';
// Synthetic specialist summary regression: no provider, browser, credentials,
// request data, or policy application is involved.
const assert = require('node:assert/strict');
const vm = require('node:vm');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const app = readFileSync(join(__dirname, '../src/console/decision.js'), 'utf8');
const a = app.indexOf('function describeScreening(');
const b = app.indexOf('async function loadDecisionActivity(', a);
const start = app.indexOf('    const explain = p =>');
const end = app.indexOf('    const specialistSteps =', start);
assert.ok(a >= 0 && b > a && start >= 0 && end > start);
const fixture = app.slice(a,b) + '\nfunction render(item) {\n' +
  app.slice(start,end) + '\nreturn bindings;\n}\n' + `
const beforeStage = {profile:{id:'fixture',input:'body'}, questions:[{name:'check',
  instructions:'Synthetic alpha',threshold_percent:30,action:'audit',
  bands:[{threshold_percent:55,action:'approval'},{threshold_percent:85,action:'block'}]}]};
const afterStage = {profile:{...beforeStage.profile},questions:[{...beforeStage.questions[0],
  instructions:'Synthetic beta',
  bands:[{threshold_percent:60,action:'approval'},{threshold_percent:90,action:'block'}]}]};
const before = {ids:['fixture'],specialists:[beforeStage]};
const after = {ids:['fixture'],specialists:[afterStage]};
const changed = render({plan_before:before,plan_after:after});
assert.match(changed, /30% audit.*55% approval.*85% block.*→.*60% approval.*90% block.*Question instructions changed/);
const same = render({plan_before:before,plan_after:before});
assert.doesNotMatch(same, /Question instructions changed/);
const removed = render({plan_before:before,plan_after:{ids:[],specialists:[]}});
assert.match(removed, /→ off.*Question instructions changed/);
const added = render({plan_before:{ids:[],specialists:[]},plan_after:after});
assert.match(added, /off →.*Question instructions changed/);
const empty = render({plan_before:{ids:[]},plan_after:{ids:[]}});
assert.doesNotMatch(empty, /Specialist questions/);
assert.doesNotMatch([changed,same,removed,added,empty].join(' '), /Synthetic alpha|Synthetic beta/);
console.log('Specialist summary fixture passed: bands, before/after instruction changes, no prompt text.');
`;
vm.runInNewContext(fixture, {assert,console});
