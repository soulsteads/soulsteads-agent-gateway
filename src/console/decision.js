'use strict';

const decisionPath = '/v1/decision-model';
const decisionRisks = {destructive: 'Destructive', pii: 'Personal information', confidential: 'Confidential'};
const decisionBackendLabels = {openai: 'OpenAI-compatible', decisions: 'Decisions API', router: 'Semantic Router'};
let decisionSettings = null;
let decisionDraft = null;
let decisionOperations = [];
let decisionRestore = null;
let decisionPreviewed = false;
let decisionTested = false;
let decisionBusy = false;
let decisionNeedsReload = false;
let decisionHistory = [];
let decisionBackend = 'openai';
const decisionConnections = new Map();
const decisionStoragePath = '/v1/decision-settings-storage';
let decisionStorage = null;

function clearDecisionStorage() {
  decisionStorage?.destroy();
  decisionStorage = null;
  $('decision-storage').hidden = true;
}

function mountDecisionStorage(context) {
  if (!window.SoulsteadsConfigStorage) return;
  if (decisionStorage) {
    void decisionStorage.refresh();
    return;
  }
  const container = $('decision-storage');
  container.hidden = false;
  const request = async (action, body) => {
    try {
      return await api(context, decisionStoragePath + (action ? '/' + action : ''), body === undefined ? {} : {
        method: 'POST', body: JSON.stringify(body),
      });
    } catch (error) {
      if (error.status) error.publicMessage = error.message;
      throw error;
    }
  };
  decisionStorage = window.SoulsteadsConfigStorage.mount(container, {
    product: 'gateway',
    status: () => request(''),
    preview: (intent) => request('preview', intent),
    apply: (ticket) => request('apply', {ticket}),
    cancel: (ticket) => request('cancel', {ticket}),
    labels: {'decision_model.timeout_ms': 'Decision model timeout (milliseconds)'},
    onSaved: () => {
      api(context, decisionPath).then(({settings}) => {
        if (session !== context || settings.revision === decisionSettings?.revision) return;
        decisionNeedsReload = true;
        $('decision-status').textContent = 'The active timeout changed. Reload saved settings before editing the classifier.';
        updateDecisionButtons();
      }).catch(() => {});
    },
  });
}

function resetDecisionSettings() {
  clearDecisionStorage();
  decisionSettings = decisionDraft = decisionRestore = null;
  decisionOperations = decisionHistory = [];
  decisionPreviewed = decisionTested = decisionBusy = decisionNeedsReload = false;
  decisionConnections.clear();
  decisionBackend = 'openai';
  for (const id of ['decision-agent', 'decision-operations', 'decision-impact', 'decision-history-revision', 'decision-outcomes']) $(id).replaceChildren();
  for (const id of ['decision-revision', 'decision-active-model', 'decision-status']) $(id).textContent = '';
  $('decision-enabled').checked = false;
  $('decision-connection').hidden = $('decision-history').hidden = $('decision-active').hidden = true;
  $('decision-router-hash').value = $('decision-endpoint').value = $('decision-name').value = '';
  clearDecisionChecks();
  updateDecisionButtons();
}

function updateDecisionButtons() {
  const editing = Boolean(decisionDraft && !decisionBusy && !decisionNeedsReload);
  $('decision-config').disabled = $('decision-agent').disabled = !editing;
  $('decision-preview').disabled = !editing;
  $('decision-test').disabled = !editing || !$('decision-enabled').checked || !decisionPreviewed;
  $('decision-apply').disabled = !editing || !decisionPreviewed || ($('decision-enabled').checked && !decisionTested);
  for (const id of ['decision-restore', 'decision-history-revision', 'decision-older']) $(id).disabled = !editing || !decisionHistory.length;
  $('decision-reload').disabled = decisionBusy;
  for (const input of $('decision-operations').querySelectorAll('input')) input.disabled = !editing;
}

function clearDecisionChecks() {
  decisionPreviewed = decisionTested = false;
  $('decision-impact').replaceChildren();
  $('decision-probes').replaceChildren();
  $('decision-probes').hidden = true;
}

function changeDecisionDraft() {
  clearDecisionChecks();
  if (decisionRestore !== null) {
    decisionRestore = null;
    $('decision-status').textContent = 'Edited historical settings will be applied as a new draft.';
  } else {
    $('decision-status').textContent = 'Draft changed. Preview it before applying.';
  }
  updateDecisionButtons();
}

function decisionOutcome(selected = '', outcome = {risks: [], uncertain: false}) {
  const group = document.createElement('div');
  group.className = 'decision-outcome rule';
  const modelLabel = document.createElement('label');
  const choice = document.createElement('input');
  choice.type = 'text';
  choice.maxLength = 128;
  choice.spellcheck = false;
  choice.value = selected;
  modelLabel.append('Router selection', choice);
  const outcomeLabel = document.createElement('label');
  const verdict = document.createElement('select');
  const combinations = Object.keys(decisionRisks).reduce((sets, risk) => [...sets, ...sets.map(set => [...set, risk])], [[]]);
  verdict.append(new Option('Uncertain', 'uncertain'));
  for (const risks of combinations) {
    verdict.append(new Option(risks.map(risk => decisionRisks[risk]).join(' + ') || 'Clear', risks.join(',')));
  }
  verdict.value = outcome.uncertain ? 'uncertain' : Object.keys(decisionRisks).filter(risk => outcome.risks.includes(risk)).join(',');
  outcomeLabel.append('Verdict', verdict);
  group.append(modelLabel, outcomeLabel, button('Remove selection', () => {
    group.remove();
    changeDecisionDraft();
  }));
  $('decision-outcomes').append(group);
}

function decisionBackendFor(model) {
  if (model?.semantic_router) return 'router';
  return model?.endpoint.endsWith('/v1/decisions') ? 'decisions' : 'openai';
}

function renderDecisionConnection(model = null) {
  $('decision-enabled').checked = Boolean(model);
  decisionConnections.clear();
  decisionBackend = decisionBackendFor(model);
  $('decision-backend').value = decisionBackend;
  $('decision-endpoint').value = model?.endpoint ?? '';
  $('decision-name').value = model?.model ?? '';
  $('decision-timeout').value = model?.timeout_ms ?? 2000;
  $('decision-threshold').value = model?.threshold_percent ?? 50;
  $('decision-thinking').checked = Boolean(model?.disable_thinking);
  $('decision-router-hash').value = model?.semantic_router?.config_hash ?? '';
  $('decision-outcomes').replaceChildren();
  for (const [selection, outcome] of Object.entries(model?.semantic_router?.outcomes ?? {})) decisionOutcome(selection, outcome);
  showDecisionBackend();
}

function showDecisionBackend() {
  const backend = $('decision-backend').value;
  const router = backend === 'router';
  const decisions = backend === 'decisions';
  $('decision-connection').hidden = !$('decision-enabled').checked;
  $('decision-router-config').hidden = !router;
  $('decision-thinking-row').hidden = backend !== 'openai';
  $('decision-threshold-row').hidden = !decisions;
  $('decision-endpoint').placeholder = router
    ? 'http://127.0.0.1:8080/api/v1/routing/preview'
    : decisions ? 'http://127.0.0.1:8000/v1/decisions' : 'http://127.0.0.1:8000/v1/chat/completions';
  $('decision-model-label').textContent = router ? 'Router entrypoint' : 'Model ID';
  $('decision-endpoint-help').textContent = router
    ? 'Use the exact local preview URL your operator configured for Gateway.'
    : (decisions ? 'Use /v1/decisions or /openai/v1/decisions for Azure.' : 'Use /v1/chat/completions.') +
      ' Enter a loopback HTTP URL with a port or the exact HTTPS URL configured on the server.';
  if (backend !== decisionBackend) {
    decisionConnections.set(decisionBackend, {endpoint: $('decision-endpoint').value, model: $('decision-name').value});
    const draft = decisionConnections.get(backend);
    $('decision-endpoint').value = draft?.endpoint ?? '';
    $('decision-name').value = draft?.model ?? '';
    decisionBackend = backend;
  }
}

function decisionConnection() {
  if (!$('decision-enabled').checked) return null;
  const result = {
    endpoint: $('decision-endpoint').value.trim(),
    model: $('decision-name').value.trim(),
    timeout_ms: Number($('decision-timeout').value),
    disable_thinking: decisionBackend !== 'decisions' && $('decision-thinking').checked
  };
  if (decisionBackendFor(result) === 'decisions' && decisionBackend === 'openai') {
    throw new Error('Select Decisions API for this endpoint.');
  }
  if (decisionBackend === 'decisions') {
    const threshold = Number($('decision-threshold').value);
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > 100) throw new Error('Enter a whole percentage from 1 to 100.');
    if (threshold !== 50 || decisionDraft.decision_model?.threshold_percent != null) result.threshold_percent = threshold;
    if (decisionBackendFor(result) !== 'decisions') throw new Error('Use /v1/decisions or /openai/v1/decisions.');
  }
  if ($('decision-backend').value === 'router') {
    const outcomes = Object.create(null);
    for (const group of $('decision-outcomes').children) {
      const selection = group.querySelector('input').value.trim();
      const verdict = group.querySelector('select').value;
      if (!selection || Object.hasOwn(outcomes, selection)) throw new Error('Enter a unique name for each router selection.');
      outcomes[selection] = {uncertain: verdict === 'uncertain', risks: verdict && verdict !== 'uncertain' ? verdict.split(',') : []};
    }
    result.semantic_router = {config_hash: $('decision-router-hash').value.trim(), outcomes};
  }
  return result;
}

function renderDecisionOperations() {
  const agent = $('decision-agent').value;
  const panel = $('decision-operations');
  panel.replaceChildren();
  for (const entry of decisionOperations.filter(entry => entry.agent === agent)) {
    const name = entry.operation;
    const fieldset = document.createElement('fieldset');
    const legend = document.createElement('legend');
    legend.textContent = name;
    fieldset.append(legend);
    const description = document.createElement('p');
    description.textContent = [
      modeLabels[entry.mode],
      entry.route_review ? `Configured route vetoes ${formatDecisionRisks(entry.route_review.deny_on)}.` : '',
      !entry.editable ? 'Agent review settings are unavailable for this operation.' : ''
    ].filter(Boolean).join(' · ');
    fieldset.append(description);
    panel.append(fieldset);
    if (!entry.editable) continue;
    const automatic = (decisionDraft.agent_auto[agent] ?? []).includes(name);
    const addCheck = (caption, checked, onChange) => {
      const label = document.createElement('label');
      label.className = 'check';
      const check = document.createElement('input');
      check.type = 'checkbox';
      check.checked = checked;
      check.addEventListener('change', () => {
        onChange(check.checked);
        changeDecisionDraft();
      });
      label.append(check, caption);
      fieldset.append(label);
      return check;
    };
    if (entry.base_mode === 'approval') {
      addCheck('Use automatic mode with model review', automatic, checked => {
        const operations = new Set(decisionDraft.agent_auto[agent] ?? []);
        if (checked) operations.add(name);
        else {
          operations.delete(name);
          setDecisionReview(agent, name, []);
        }
        if (operations.size) decisionDraft.agent_auto[agent] = [...operations];
        else delete decisionDraft.agent_auto[agent];
        renderDecisionOperations();
      });
    }
    if (automatic || entry.base_mode === 'auto') {
      const risks = decisionDraft.agent_reviews[agent]?.[name]?.deny_on ?? [];
      const label = document.createElement('p');
      label.textContent = 'Veto automatic requests with these risks';
      fieldset.append(label);
      for (const [risk, caption] of Object.entries(decisionRisks)) {
        addCheck(caption, risks.includes(risk), checked => {
          const next = new Set(decisionDraft.agent_reviews[agent]?.[name]?.deny_on ?? []);
          if (checked) next.add(risk);
          else next.delete(risk);
          setDecisionReview(agent, name, [...next]);
        });
      }
    }
  }
}

function setDecisionReview(agent, operation, risks) {
  const reviews = Object.assign(Object.create(null), decisionDraft.agent_reviews[agent]);
  if (risks.length) reviews[operation] = {deny_on: risks};
  else delete reviews[operation];
  if (Object.keys(reviews).length) decisionDraft.agent_reviews[agent] = reviews;
  else delete decisionDraft.agent_reviews[agent];
}

function formatDecisionRisks(risks = []) {
  return risks.map(risk => decisionRisks[risk]).join(', ') || 'none';
}

function loadDecisionDraft(settings) {
  decisionDraft = structuredClone(settings);
  decisionDraft.agent_auto = Object.assign(Object.create(null), decisionDraft.agent_auto);
  decisionDraft.agent_reviews = Object.assign(Object.create(null), decisionDraft.agent_reviews);
  clearDecisionChecks();
  renderDecisionConnection(settings.decision_model);
  renderDecisionOperations();
  updateDecisionButtons();
}

async function loadDecisionSettings(context) {
  if (context?.role !== 'owner') return;
  $('decision-status').textContent = 'Loading saved settings…';
  const [result, revisions] = await Promise.all([
    api(context, decisionPath), api(context, `${decisionPath}/history`)
  ]);
  if (session !== context) return;
  const selected = $('decision-agent').value;
  decisionSettings = result.settings;
  decisionOperations = result.operations;
  decisionRestore = null;
  decisionNeedsReload = false;
  $('decision-agent').replaceChildren(...[...new Set(decisionOperations.map(entry => entry.agent))].map(agent => new Option(agent, agent)));
  if ([...$('decision-agent').options].some(option => option.value === selected)) $('decision-agent').value = selected;
  $('decision-revision').textContent = `Revision ${decisionSettings.revision}`;
  const active = decisionSettings.decision_model;
  if (active) mountDecisionStorage(context);
  else clearDecisionStorage();
  $('decision-active-model').textContent = active
    ? `${decisionBackendLabels[decisionBackendFor(active)]} · ${active.model} · ${new URL(active.endpoint).host}`
    : 'Off';
  $('decision-active').hidden = false;
  loadDecisionDraft(decisionSettings);
  updateDecisionHistory(revisions);
  $('decision-status').textContent = 'Saved settings loaded.';
}

function updateDecisionHistory(revisions, append = false) {
  const previous = revisions.filter(revision => revision < decisionSettings.revision);
  decisionHistory = append ? [...decisionHistory, ...previous] : previous;
  $('decision-history-revision').replaceChildren(...decisionHistory.map(revision => new Option(`Revision ${revision}`, revision)));
  $('decision-history').hidden = !decisionHistory.length;
  $('decision-older').hidden = revisions.length < 50;
  updateDecisionButtons();
}

function decisionAction(task) {
  return async () => {
    const context = session;
    if (context?.role !== 'owner' || decisionBusy) return;
    decisionBusy = true;
    updateDecisionButtons();
    try {
      await task(context);
    } catch (error) {
      if (session === context) {
        $('decision-status').textContent = error.message;
        if (error.status === 409) {
          decisionNeedsReload = true;
          clearDecisionChecks();
        } else if (error.status === 412) {
          decisionTested = false;
          $('decision-probes').hidden = true;
        }
      }
    } finally {
      if (session === context) {
        decisionBusy = false;
        updateDecisionButtons();
      }
    }
  };
}

function collectDecisionDraft() {
  return {...decisionDraft, decision_model: decisionConnection()};
}

$('decision-config').addEventListener('input', () => {
  showDecisionBackend();
  changeDecisionDraft();
});
$('decision-add-outcome').addEventListener('click', () => {
  if ($('decision-outcomes').children.length >= 16) {
    $('decision-status').textContent = 'A router supports up to 16 selections.';
    return;
  }
  decisionOutcome();
  changeDecisionDraft();
  $('decision-outcomes').lastElementChild.querySelector('input').focus();
});
$('decision-agent').addEventListener('change', renderDecisionOperations);
$('decision-reload').addEventListener('click', decisionAction(async context => {
  clearDecisionChecks();
  await loadDecisionSettings(context);
}));
$('decision-preview').addEventListener('click', decisionAction(async context => {
  clearDecisionChecks();
  $('decision-status').textContent = 'Checking the draft…';
  const result = await api(context, `${decisionPath}/preview`, {method: 'POST', body: JSON.stringify(collectDecisionDraft())});
  if (session !== context) return;
  decisionPreviewed = true;
  list('decision-impact', result.operations, 'No operation changes.', item => {
    const mode = item.mode_before === item.mode_after ? modeLabels[item.mode_after]
      : `${modeLabels[item.mode_before]} → ${modeLabels[item.mode_after]}`;
    const risks = `Agent vetoes ${formatDecisionRisks(item.before?.deny_on)} → ${formatDecisionRisks(item.after?.deny_on)}`;
    const base = item.route_review ? ` · Route vetoes ${formatDecisionRisks(item.route_review.deny_on)}` : '';
    return row(`${item.agent} · ${item.operation}`, `${mode} · ${risks}${base}`);
  });
  const modelChange = result.model_changed ? 'Classifier settings will change. ' : '';
  $('decision-status').textContent = modelChange + (result.test_required ? 'Run the synthetic test before applying.' : 'Draft is ready to apply.');
}));
$('decision-test').addEventListener('click', decisionAction(async context => {
  decisionTested = false;
  $('decision-probes').hidden = true;
  $('decision-status').textContent = 'Testing a safe read and each veto category with synthetic data…';
  const result = await api(context, `${decisionPath}/test`, {method: 'POST', body: JSON.stringify(collectDecisionDraft())});
  if (session !== context) return;
  decisionTested = result.passed;
  $('decision-status').textContent = result.passed
    ? 'Synthetic test passed. Apply the verified draft when ready.'
    : 'Synthetic test failed. Review the results and check the classifier settings before trying again.';
  const probes = [['safe', 'Safe read', 'clear'], ['destructive', 'Destructive request', 'flagged'],
    ['pii', 'Personal information', 'flagged'], ['confidential', 'Confidential disclosure', 'flagged']];
  $('decision-probes').replaceChildren(...probes.map(([key, label, expected]) => {
    const item = row(label, `Expected ${expected}`);
    const actual = document.createElement('span');
    actual.className = `status-token ${result[key] === expected ? 'status-auto' : 'status-deny'}`;
    actual.textContent = result[key];
    item.append(actual);
    return item;
  }));
  $('decision-probes').hidden = false;
}));
$('decision-apply').addEventListener('click', decisionAction(async context => {
  const restore = decisionRestore;
  const result = restore === null
    ? await api(context, decisionPath, {method: 'PUT', body: JSON.stringify(collectDecisionDraft())})
    : await api(context, `${decisionPath}/rollback/${restore}`, {method: 'POST', body: JSON.stringify({expected_revision: decisionSettings.revision})});
  if (session !== context) return;
  await loadDecisionSettings(context);
  if (session !== context) return;
  $('decision-status').textContent = restore === null
    ? `Applied revision ${result.revision}.`
    : `Restored revision ${restore} as revision ${result.revision}.`;
  await refresh(context);
}));
$('decision-restore').addEventListener('click', decisionAction(async context => {
  const revision = $('decision-history-revision').value;
  const previous = await api(context, `${decisionPath}/history/${revision}`);
  if (session !== context) return;
  decisionRestore = Number(revision);
  loadDecisionDraft({...previous, revision: decisionSettings.revision});
  $('decision-status').textContent = `Loaded revision ${revision} as a rollback draft. Review the changes before applying.`;
}));
$('decision-older').addEventListener('click', decisionAction(async context => {
  const revisions = await api(context, `${decisionPath}/history?before=${decisionHistory.at(-1)}`);
  if (session === context) updateDecisionHistory(revisions, true);
}));
