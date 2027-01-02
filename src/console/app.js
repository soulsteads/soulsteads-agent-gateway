'use strict';
const $ = id => document.getElementById(id);
let session = null;
let data = null;
let currentPreview = null;
let previewTrigger = null;
let previewVersion = 0;
let busy = false;
const registrationMeta = document.querySelector('meta[name="soulsteads-local-registration"]');
let registrationGrant = registrationMeta?.content || '';
if (registrationMeta) {
  registrationMeta.remove();
  history.replaceState(null, '', '/console');
}
let registrationPending = false;
const desktop = location.protocol === 'http:' && location.hostname === '127.0.0.1'
  && navigator.userAgent.endsWith(' SoulsteadsDesktop/gateway');
const desktopHeaders = desktop ? {'X-Soulsteads-Desktop':'1'} : {};
const isDesktopSession = key => desktop && key?.startsWith('desktop.');

function notice(message, error = false) {
  $('notice').textContent = message;
  $('notice').classList.toggle('error', error);
}

async function api(context, path, options = {}, {signal = context?.controller?.signal, expectStatus} = {}) {
  const headers = {Accept: 'application/json'};
  Object.assign(headers, options.headers);
  const nativeSession = isDesktopSession(context?.key);
  if (nativeSession) Object.assign(headers, desktopHeaders, {Authorization:`DesktopSession ${context.key}`});
  else if (context?.key) headers.Authorization = `Bearer ${context.key}`;
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(path, {
    ...options, headers, cache: 'no-store', credentials: 'same-origin', redirect: 'error', signal
  });
  if (response.status === 401 && nativeSession && context === session &&
      (path === '/v1/console/inventory' || response.headers.get('x-soulsteads-desktop-session') === 'ended')) {
    lock(false);
    notice('Desktop session ended. Sign in again.', true);
  }
  if (response.ok && expectStatus !== undefined && response.status !== expectStatus) {
    throw new Error('Unexpected gateway response.');
  }
  if (response.status === 204) return null;
  const payload = await response.json().catch(() => null);
  if (!response.ok) {
    const messages = {
      400: 'Check the submitted values and try again.',
      401: 'Credentials were not accepted. Sign in and try again.',
      403: 'Your account cannot perform this action.',
      404: 'This item is no longer available.',
      409: 'This action conflicts with current state. Refresh and try again.',
      422: 'Check the required fields and try again.',
      429: 'Too many attempts. Wait before trying again.',
      503: 'The service is temporarily unavailable. Try again shortly.'
    };
    const error = new Error(payload?.error || messages[response.status] || `Gateway request failed (${response.status}).`);
    error.status = response.status;
    throw error;
  }
  return payload;
}

const icons = {
  brand: ['M4 21V10A8 8 0 0 1 20 10V21M8 14H16M12.5 10.5 16 14 12.5 17.5'],
  layout: ['M4 4h16v16H4z', 'M4 10h16M10 10v10'],
  routes: ['M7 5h10m-10 7h10m-10 7h10', 'M3.5 5h.01M3.5 12h.01M3.5 19h.01', 'M20 4v2m0 5v2m0 5v2'],
  stamp: ['M8 14h8l1-4a5 5 0 0 0-10 0z', 'M5 14h14v4H5zM5 21h14'],
  key: ['M13 10a4.5 4.5 0 1 1 3.2 4.3L10 20H5v-5l6.5-6.5', 'M17.5 9h.01'],
  users: ['M15.5 21v-2a4 4 0 0 0-4-4h-5a4 4 0 0 0-4 4v2', 'M12.5 7a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0z', 'M18 4a3.5 3.5 0 0 1 0 6.5M21.5 21v-2a4 4 0 0 0-3-3.9'],
  shield: ['M12 3 4.5 6v5.5c0 4.9 3.5 8 7.5 9.5 4-1.5 7.5-4.6 7.5-9.5V6z', 'm9 12 2 2 4-4'],
  cpu: ['M6 6h12v12H6zM9 9h6v6H9z', 'M9 3v3m6-3v3m-6 12v3m6-3v3M3 9h3m-3 6h3m12-6h3m-3 6h3'],
  link: ['M9 15l6-6', 'm8.4 11.5-2 2a3.6 3.6 0 0 0 5.1 5.1l2-2', 'm10.5 7.4 2-2a3.6 3.6 0 0 1 5.1 5.1l-2 2'],
  plug: ['M8 3v6m8-6v6M5 9h14v3a7 7 0 0 1-14 0zM12 19v3'],
  receipt: ['M5 3h14v18l-3-2-4 2-4-2-3 2z', 'M8 8h8M8 12h8M8 16h5'],
  list: ['M7 3h10l3 3v15H4V3z', 'M8 8h8M8 12h8M8 16h7'],
  menu: ['M4 6h16M4 12h16M4 18h16'],
  refresh: ['M20 7v5h-5M4 17v-5h5', 'M6.5 8a6.4 6.4 0 0 1 10.4-2l3 3M4 15l3 3a6.4 6.4 0 0 0 10.5-2'],
  logout: ['M10 4H4v16h6M9 12h11m-4-4 4 4-4 4'],
  check: ['m5 12 4 4L19 6'],
  lock: ['M6 11h12v9H6zM8.5 11V7.5a3.5 3.5 0 0 1 7 0V11M12 15v2'],
  x: ['M6 6l12 12M18 6 6 18'],
  search: ['M15.5 15.5 20 20', 'M17 10.8a6.2 6.2 0 1 1-12.4 0 6.2 6.2 0 0 1 12.4 0z'],
  chevron: ['m6 9 6 6 6-6'],
  arrow: ['M5 12h14m-5-5 5 5-5 5'],
  alert: ['M12 3 2.5 20h19zM12 9v4m0 4h.01'],
  globe: ['M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z', 'M3 12h18M12 3c5 5 5 13 0 18-5-5-5-13 0-18z'],
  clock: ['M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z', 'M12 7v5l3 2'],
  plus: ['M12 5v14M5 12h14'],
  download: ['M12 3v12m-4-4 4 4 4-4M4 16v5h16v-5']
};

function icon(name) {
  const namespace = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(namespace, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.7');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('focusable', 'false');
  svg.setAttribute('aria-hidden', 'true');
  for (const geometry of icons[name] ?? icons.routes) {
    const path = document.createElementNS(namespace, 'path');
    path.setAttribute('d', geometry);
    svg.append(path);
  }
  return svg;
}

for (const node of document.querySelectorAll('[data-icon]')) node.prepend(icon(node.dataset.icon));

function button(label, handler, kind = 'secondary') {
  const element = document.createElement('button');
  element.type = 'button';
  element.textContent = label;
  element.className = kind;
  element.addEventListener('click', handler);
  return element;
}

function list(id, records, empty, render) {
  const parent = $(id);
  parent.replaceChildren();
  if (!records.length) {
    const item = document.createElement('li');
    item.className = 'empty-state';
    item.append(icon('routes'), document.createTextNode(empty));
    parent.append(item);
    return;
  }
  for (const record of records) parent.append(render(record));
}

function row(title, detail, action) {
  const item = document.createElement('li');
  const info = document.createElement('div');
  const main = document.createElement('strong');
  const sub = document.createElement('div');
  item.className = 'row';
  main.textContent = title;
  sub.className = 'subline';
  sub.textContent = detail;
  info.append(main, sub);
  item.append(info);
  if (action) item.append(action);
  return item;
}

function permittedDestinations(routes) {
  return new Set(routes.filter(route => route.domain_allowed).map(route => route.name));
}

function issuableWorkloadRoutes(agent, destinations) {
  return !agent || agent.suspended ? [] : agent.routes.filter(route => destinations.has(route));
}

function renderScopes(keep = []) {
  const agentSelect = $('agent');
  const agent = data.agents.find(item => item.name === agentSelect.value);
  const routes = issuableWorkloadRoutes(agent, permittedDestinations(data.routes));
  const atCapacity = routes.length > 0 && agent.has_key_capacity === false;
  const capacity = $('key-capacity');
  capacity.hidden = !atCapacity;
  capacity.textContent = atCapacity
    ? 'No key capacity at last refresh. Select another agent, or refresh inventory after a key expires or is revoked.'
    : '';
  $('scopes').replaceChildren();
  for (const route of routes) {
    const label = document.createElement('label');
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.value = route;
    input.checked = keep.includes(route);
    const posting = data.routes.find(item => item.name === route)?.posting;
    const mode = agent.modes?.[route] === 'approval' ? 'approval required'
      : posting ? 'automatic for exact messages only' : 'automatic';
    label.append(input, ` ${route} · ${mode}`);
    $('scopes').append(label);
  }
  const issue = $('issue-button');
  const issueFocused = document.activeElement === issue;
  issue.disabled = !routes.length || atCapacity;
  if (issue.disabled && issueFocused) agentSelect.focus();
}

function checkoutAmount(currency, minor) {
  return currency.toUpperCase() + ' ' + (minor / 100).toFixed(2);
}

function postingPolicy(posting) {
  return [posting.plugin.kind.replaceAll('_', ' '), posting.max_chars + ' characters',
    posting.deny_patterns + ' blocked patterns', posting.preapproved + ' exact messages',
    posting.listed_only && 'Only listed messages allowed'].filter(Boolean).join(' · ');
}

function checkoutPolicy(wallet) {
  return [wallet.merchant, wallet.item, checkoutAmount(wallet.currency, wallet.unit_amount) + ' each',
    'Up to ' + wallet.max_quantity, checkoutAmount(wallet.currency, wallet.daily_limit) + ' per UTC day',
    'Owner completes payment on Stripe'].join(' · ');
}

function render(inventory) {
  data = inventory;
  renderDashboard(inventory);
  const previousEffective = $('effective-agent').value;
  $('effective-agent').replaceChildren(...data.agents.map(item => new Option(item.name, item.name)));
  if (data.agents.some(item => item.name === previousEffective)) $('effective-agent').value = previousEffective;
  renderEffective();
  clearPreview();
  $('approval-count').textContent = `${data.approvals.length} active at refresh`;
  $('approval-snapshot').textContent = `Queue received at ${new Date().toISOString()}. Request numbers and expiry times reflect this snapshot only; refresh for current status.`;
  $('key-count').textContent = `${data.keys.length} unexpired at refresh`;
  $('key-snapshot').textContent = `Inventory received at ${new Date().toISOString()}. Keys and remaining lifetimes below reflect that snapshot; select Refresh inventory for current state.`;
  list('approval-list', data.approvals.map((item, index) => ({item, number: index + 1})), 'No active approvals at refresh.', ({item, number}) => row(
    `Request ${number} · ${item.agent} · ${item.route}`,
    `${item.method} · ${item.stale_policy ? 'Policy changed. Request again' : item.approved ? 'Approved, awaiting use' : `${item.approvals_recorded} of ${item.approvals_required} approvals`} · ${item.expires_in_seconds}s remaining at refresh`,
    button('Inspect', event => inspect(item.id, event.currentTarget, number))));
  const keyList = $('key-list');
  const focusedKeyAction = document.activeElement;
  const focusedKeyIndex = [...keyList.querySelectorAll('button')].indexOf(focusedKeyAction);
  list('key-list', data.keys, 'No active keys at refresh.', item => {
    const revoke = button('Revoke', () => {
      if (window.confirm('Revoke this workload key and remove its pending approvals?')) {
        mutate(`/v1/keys/${encodeURIComponent(item.id)}`, {method: 'DELETE'}, 'Workload key revoked.');
      }
    }, 'danger');
    revoke.dataset.keyId = item.id;
    return row(`${item.agent} · ${item.id}`,
      `${item.routes.join(', ')}${item.task_scoped ? ' · Task scoped' : ''} · ${item.issuer ? `Issued by ${item.issuer}` : 'No operator issuer'}${item.suspended ? ' · Suspended' : ''} · ${item.expires_in_seconds}s remaining at refresh`,
      revoke);
  });
  if (focusedKeyIndex >= 0) {
    const actions = [...keyList.querySelectorAll('button')];
    const sameKey = actions.find(action => action.dataset.keyId === focusedKeyAction.dataset.keyId);
    (sameKey ?? actions[Math.min(focusedKeyIndex, actions.length - 1)] ?? $('key-list-title')).focus();
  }
  list('route-list', data.routes, 'No configured routes.', route => {
    const controls = [
      route.domain_allowed ? 'Domain permitted' : 'Domain blocked',
      route.consequential ? describeGovernance(route.consequential) : route.approval_required && 'Operator approval',
      route.posting && postingPolicy(route.posting),
      route.wallet && checkoutPolicy(route.wallet),
      route.model_review && 'Route-level model review',
      route.request_contract && 'Request contract',
      route.response_contract && 'Response contract',
      route.request_plugins?.length && `Request plugins · ${route.request_plugins.join(', ')}`,
      route.response_plugins?.length && `Response plugins · ${route.response_plugins.join(', ')}`,
    ].filter(Boolean);
    const item = row(`${route.method} · ${route.name}`, route.destination);
    const list = element('ul');
    list.className = 'route-controls';
    for (const control of controls) list.append(element('li', control));
    item.firstChild.append(list);
    return item;
  });
  $('identity-controls').hidden = session?.role !== 'owner';
  if (session?.role === 'owner') {
    const identities = [
      ...data.agents.map(item => ({...item, kind: 'workload'})),
      ...data.operator_identities.map(item => ({...item, kind: 'operator'})),
    ];
    list('identity-list', identities, 'No configured identities.', item => {
      const count = data.keys.filter(key => (item.kind === 'workload' ? key.agent : key.issuer) === item.name).length;
      const state = item.suspended ? 'Suspended' : 'Enabled';
      const label = item.suspended ? 'Resume' : 'Suspend';
      const action =
        item.kind === 'operator' && item.name === session.username ? null : button(label, () => {
          if (window.confirm(`${label} ${item.kind} ${item.name} and its ${count} grants unexpired at refresh?`)) {
            mutate(`/v1/identities/${item.kind}/${encodeURIComponent(item.name)}`, {
              method: 'PUT', body: JSON.stringify({suspended: !item.suspended})
            }, item.suspended ? 'Identity resumed.' : 'Identity suspended.');
          }
        }, item.suspended ? 'secondary' : 'danger');
      return row(item.name, `${item.kind} · ${state} · ${count} grants unexpired at refresh`, action);
    });
  }
  const previous = $('agent').value;
  const keep = Array.from($('scopes').querySelectorAll('input:checked'), input => input.value);
  $('agent').replaceChildren(...data.agents.map(item => new Option(item.name, item.name)));
  if (data.agents.some(item => item.name === previous)) $('agent').value = previous;
  renderScopes(previous === $('agent').value ? keep : []);
}

function describeGovernance(controls) {
  return `Two distinct operator approvals · ${controls.operation_daily_limit} per day for this operation · ${controls.account_daily_limit} per day for ${controls.account}`;
}

const modeLabels = {deny: 'Blocked by agent or request policy', approval: 'Human approval', auto: 'Automatic'};

const effectiveModes = [
  {value:'all', label:'All operations', icon:'routes'},
  {value:'auto', label:'Automatic', icon:'check'},
  {value:'approval', label:'Human approval', icon:'lock'},
  {value:'deny', label:'Blocked', icon:'x'}
];
let effectiveMode = 'all';

function effectiveOperation(agent, route) {
  const mode = agent.modes[route.name];
  const reason = agent.suspended ? 'Workload suspended'
    : !route.domain_allowed ? 'Blocked by destination policy'
    : mode === 'deny' ? modeLabels.deny : '';
  return {
    ...route,
    effectiveMode: reason ? 'deny' : mode,
    reason,
    reviewed: !reason && agent.reviewed_routes?.includes(route.name)
  };
}

function routeToken(name, text, kind = '') {
  const token = element('span');
  token.className = `status-token ${kind}`;
  token.append(icon(name), text);
  return token;
}

function operationRow(route) {
  const item = element('li');
  item.className = 'operation-row';
  const operation = element('div');
  const title = element('div');
  title.className = 'operation-name';
  const method = element('span', route.method);
  method.className = `method method-${route.method.toLowerCase()}`;
  title.append(method, element('strong', route.name));
  const destination = element('div', route.destination);
  destination.className = 'operation-destination';
  operation.append(title, destination);

  const mode = element('div');
  mode.className = 'operation-mode';
  const status = effectiveModes.find(item => item.value === route.effectiveMode);
  const limited = route.posting && route.effectiveMode === 'auto';
  mode.append(routeToken(status.icon, limited ? 'Automatic for exact messages' : status.label, `status-${status.value}`));
  if (limited) mode.append(element('div', route.posting.listed_only
    ? 'Other messages are blocked.' : 'Other messages require approval.'));
  if (route.reason) {
    const detail = element('div', route.reason);
    detail.className = 'subline';
    mode.append(detail);
  }

  const controls = element('div');
  controls.className = 'operation-controls';
  if (route.effectiveMode === 'deny') {
    controls.append(element('span', '—'));
  } else {
    if (route.reviewed) controls.append(routeToken('cpu', 'Model review required', 'status-review'));
    if (route.consequential) {
      const detail = element('div', describeGovernance(route.consequential));
      detail.className = 'subline';
      controls.append(detail);
    }
    if (route.wallet) controls.append(element('div', checkoutPolicy(route.wallet)));
    if (route.posting) controls.append(element('div', postingPolicy(route.posting)));
    if (!route.wallet && !route.posting && !route.reviewed && !route.consequential) controls.append(element('span', '—'));
  }
  item.append(operation, mode, controls);
  return item;
}

function renderEffective() {
  if (!data) return;
  const agent = data.agents.find(item => item.name === $('effective-agent').value);
  $('route-count').textContent = `Policy revision ${data.policy_revision}`;
  const routes = data.routes.filter(route => Object.hasOwn(agent?.modes ?? {}, route.name))
    .map(route => effectiveOperation(agent, route));
  const search = $('effective-search').value.trim().toLowerCase();
  const matching = routes.filter(route => `${route.method} ${route.name} ${route.destination}`.toLowerCase().includes(search));
  const selected = matching.filter(route => effectiveMode === 'all' || effectiveMode === route.effectiveMode);
  for (const mode of effectiveModes) {
    const control = $(`effective-mode-${mode.value}`);
    const count = mode.value === 'all' ? matching.length : matching.filter(route => route.effectiveMode === mode.value).length;
    control.querySelector('.mode-number').textContent = count;
    control.setAttribute('aria-pressed', String(effectiveMode === mode.value));
  }
  $('effective-count').textContent = selected.length === routes.length
    ? `${routes.length} ${routes.length === 1 ? 'operation' : 'operations'}`
    : `${selected.length} of ${routes.length} operations`;
  list('effective-list', selected, routes.length ? 'No operations match these filters.' : 'No operations for this agent.', operationRow);
}

for (const mode of effectiveModes) {
  const control = button(mode.label, () => {
    effectiveMode = mode.value;
    renderEffective();
  }, 'mode-filter');
  control.id = `effective-mode-${mode.value}`;
  control.prepend(icon(mode.icon));
  const count = element('span', '0');
  count.className = 'mode-number';
  control.append(count);
  $('effective-modes').append(control);
}

$('effective-agent').addEventListener('change', () => {
  effectiveMode = 'all';
  renderEffective();
});
$('effective-search').addEventListener('input', renderEffective);

const links = [...document.querySelectorAll('[data-section]')];

function setNavigationOpen(open) {
  $('nav-toggle').setAttribute('aria-expanded', String(open));
  $('console-nav').classList.toggle('is-open', open);
}

$('nav-toggle').addEventListener('click', () => {
  setNavigationOpen($('nav-toggle').getAttribute('aria-expanded') !== 'true');
});
$('console-nav').addEventListener('keydown', event => {
  if (event.key === 'Escape' && $('nav-toggle').getAttribute('aria-expanded') === 'true') {
    setNavigationOpen(false);
    $('nav-toggle').focus();
  }
});

function showSection(id, focus = false) {
  const target = links.find(link => link.dataset.section === id && !link.hidden)
    ?? links.find(link => !link.hidden);
  if (!target) return;
  for (const link of links) {
    const active = link === target;
    if (active) link.setAttribute('aria-current', 'location');
    else link.removeAttribute('aria-current');
    $(link.dataset.section).hidden = !active;
  }
  const title = target.textContent.trim();
  $('section-context').textContent = title;
  $('nav-toggle-title').textContent = title;
  $('nav-toggle').setAttribute('aria-label', `Console sections, current: ${title}`);
  setNavigationOpen(false);
  if (target.dataset.section !== 'approvals') clearPreview();
  if (target.dataset.section !== 'keys') {
    clearKey();
    clearEnrollmentReview();
  }
  if (focus) {
    const heading = $(target.dataset.section).querySelector('h1, h2') ?? $(target.dataset.section);
    heading.tabIndex = -1;
    heading.focus();
  }
}

for (const link of links) link.addEventListener('click', event => {
  event.preventDefault();
  if (location.hash !== link.hash) {
    // Give the already visible pane its canonical URL without adding a Back step.
    if (link.getAttribute('aria-current') === 'location') history.replaceState(null, '', link.hash);
    else history.pushState(null, '', link.hash);
  }
  notice('');
  showSection(link.dataset.section, true);
});

document.querySelector('.skip').addEventListener('click', event => {
  // Move focus without replacing the active section's fragment or history entry.
  event.preventDefault();
  const main = $('main');
  main.focus({preventScroll: true});
  main.scrollIntoView();
});

window.addEventListener('popstate', () => {
  if ($('workspace').hidden) return;
  const id = location.hash.slice(1);
  // Leave non-section anchors, such as the skip link's #main, alone.
  if (id && !links.some(link => link.dataset.section === id)) return;
  notice('');
  showSection(id, true);
});

function clearPreview(restoreFocus = false) {
  const trigger = previewTrigger;
  previewTrigger = null;
  previewVersion++;
  currentPreview = null;
  $('preview').textContent = '';
  $('detail-title').textContent = 'Request preview';
  $('approval-detail').hidden = true;
  if (restoreFocus && trigger?.isConnected) trigger.focus();
}

function clearKey() {
  $('new-key').value = '';
  $('issued').hidden = true;
}

function lock(showNotice = true) {
  $('grant-purpose').value='';
  if (session) {
    session.controller.abort();
    session.key = '';
  }
  session = null;
  $('password-change').close();
  resetPasswordChange();
  $('open-password-change').hidden = true;
  data = null;
  resetDashboard();
  busy = false;
  clearPreview();
  $('approval-count').textContent = '';
  $('approval-snapshot').textContent = '';
  clearKey();
  for (const id of ['approval-list', 'key-list', 'route-list', 'effective-list', 'effective-agent', 'agent', 'scopes']) $(id).replaceChildren();
  $('admin-key').value = '';
  $('workspace').hidden = $('console-nav').hidden = $('nav-toggle').hidden = $('section-context').hidden = true;
  $('auth-intro').hidden = false;
  document.body.classList.add('signed-out');
  $('effective-search').value = '';
  effectiveMode = 'all';
  setNavigationOpen(false);
  $('unlock').hidden = authMode !== 'legacy';
  $('session-controls').hidden = true;
  $('auth-panel').hidden = authMode === 'legacy';
  $('audit-list').replaceChildren();
  clearConnectedAccounts();
  resetReceipts();
  $('oauth-providers').replaceChildren();
  $('web-providers').replaceChildren();
  $('autofill-routes').replaceChildren();
  autofillGeneration++;
  $('rule-impact').replaceChildren();
  $('revision').replaceChildren();
  $('policy-history').hidden = true;
  resetDecisionSettings();
  resetWorkloadEnrollments();
  resetBrowsers();
  $('audit-next').hidden = true;
  auditCursor = null;
  auditGeneration++;
  auditEvents = [];
  for (const id of ['rules-status', 'provider-status', 'audit-status', 'connection-status', 'autofill-status']) $(id).textContent = '';
  $('identity').textContent = '';
  $('users').replaceChildren();
  $('user-form').reset();
  $('rule-agents').replaceChildren();
  $('rules-agent').replaceChildren();
  draft = validatedRules = restoreRevision = null;
  draftDirty = false;
  savingRules = false;
  if (authMode === 'login' || authMode === 'setup') {
    renderAuth();
    if (showNotice) $('auth-panel').querySelector('button, input')?.focus();
  }
  if (showNotice) notice('Console locked.');
  if (authMode === 'legacy') $('admin-key').focus();
}

$('connect').addEventListener('submit', async event => {
  event.preventDefault();
  if (session || authMode !== 'legacy') return;
  const key = $('admin-key').value;
  $('admin-key').value = '';
  try { await connectConsole({key, controller: new AbortController()}); }
  catch (error) { notice(error.message, true); }
});

async function connectConsole(context) {
  session = context;
  try {
    await refresh(context);
    if (session !== context) return;
    for (const link of links) {
      const id = link.dataset.section;
      link.hidden = (id === 'receipts' && !['owner','operator'].includes(context.role)) || (['approvals', 'keys'].includes(id) && context.role === 'viewer')
        || (['user-admin', 'providers', 'connections', 'audit', 'decision-admin', 'browsers'].includes(id) && context.role !== 'owner')
        || (id === 'rules-admin' && !context.role);
    }
    for (const group of $('console-nav').querySelectorAll('.nav-group')) {
      group.hidden = !group.querySelector('a:not([hidden])');
    }
    document.body.classList.remove('signed-out');
    $('workspace').hidden = $('session-controls').hidden = $('console-nav').hidden = $('nav-toggle').hidden = $('section-context').hidden = false;
    $('auth-intro').hidden = true;
    $('unlock').hidden = $('auth-panel').hidden = true;
    $('identity').textContent = context.role ? `${context.username} · ${context.role}` : 'Admin key session';
    $('open-password-change').hidden = !context.localAccount;
    showSection(location.hash.slice(1), true);
    if (context.role) {
      $('rules-status').textContent = 'Loading saved policy…';
      if (context.role === 'owner') {
        $('users').textContent = 'Loading accounts…';
        $('provider-status').textContent = 'Loading enrollment status…';
        $('autofill-status').textContent = 'Loading autofill settings…';
        $('enrollment-controls').hidden = false;
        $('enrollment-status').textContent = 'Loading workload enrollment…';
        $('connection-status').textContent = 'Loading connected accounts…';
        $('audit-status').textContent = 'Loading audit events…';
      }
      const loaders = [
        ['users', loadUsers], ['rules-status', loadRules], ['provider-status', loadProviders],
        ['audit-status', loadAudit], ['connection-status', loadConnectedAccounts],
        ['decision-status', loadDecisionSettings], ['autofill-status', loadAutofill],
        ['browser-status', loadBrowsers], ['enrollment-status', loadWorkloadEnrollments], ['receipts-status', loadReceipts]
      ];
      for (const [status, load] of loaders) {
        load(context).then(() => {
          if (session === context && status === 'connection-status' && context.role === 'owner') $(status).textContent = '';
        }).catch(error => {
          if (session === context) $(status).textContent = error.message;
        });
      }
    }
    notice('');
  } catch (error) {
    if (session === context) lock(false);
    throw error;
  }
}

async function refresh(context = session) {
  const inventory = await api(context, '/v1/console/inventory');
  if (session === context) render(inventory);
}

async function inspect(id, trigger, number) {
  const context = session;
  const version = ++previewVersion;
  try {
    const item = await api(context, `/v1/approvals/${encodeURIComponent(id)}`);
    if (session !== context || version !== previewVersion) return;
    currentPreview = {id, approvalsRequired: item.approvals_required};
    $('detail-title').textContent = `Request ${number} preview`;
    previewTrigger = trigger;
    const route = data?.routes?.find(r => r.name === item.route);
    let preview = item.body;
    if (preview && (route?.wallet || route?.posting)) {
      const action = JSON.parse(preview);
      const heading = route.wallet
        ? 'Create one checkout for ' + checkoutAmount(action.checkout.currency, action.total_minor)
          + '. An owner must complete payment separately on Stripe.'
        : 'Publish this exact message';
      preview = heading + '\n' + JSON.stringify(action, null, 2);
    }
    $('preview').textContent = `${item.agent} · ${item.route}\n${item.method} ${item.destination}\n\n${item.approved ? 'Already approved. Preview body removed.' : preview ?? '(No request body)'}`;
    $('approve').disabled = item.approved || item.already_voted || item.stale_policy;
    $('approve').textContent = item.approvals_required > 1
      ? `Record approval (${item.approvals_recorded} of ${item.approvals_required} recorded)`
      : 'Approve once';
    $('approval-detail').hidden = false;
    $('detail-title').focus();
    notice(item.stale_policy ? 'Policy changed. The workload must request approval again.' : 'Inspect the request before deciding.');
  } catch (error) {
    if (session === context && version === previewVersion) notice(error.message, true);
  }
}

async function mutate(path, options, message, onSuccess = () => {}) {
  if (!session || busy) return;
  const context = session;
  busy = true;
  try {
    const result = await api(context, path, options);
    if (session !== context) return;
    onSuccess(result);
    notice(message);
    try { await refresh(context); }
    catch (_) { if (session === context) notice(`${message} Inventory refresh failed.`, true); }
  } catch (error) {
    if (session === context) notice(error.message, true);
  } finally {
    if (session === context) busy = false;
  }
}

$('agent').addEventListener('change', () => { $('grant-purpose').value=''; renderScopes(); });
$('issue').addEventListener('submit', event => {
  event.preventDefault();
  if ($('issue-button').disabled) return;
  const routes = Array.from($('scopes').querySelectorAll('input:checked'), input => input.value);
  if (!routes.length) { notice('Select at least one allowed operation.', true); return; }
  clearKey();
  mutate('/v1/keys', {method: 'POST', body: JSON.stringify({agent: $('agent').value, routes, task:$('grant-purpose').value.trim() || undefined, ttl_seconds: Number($('ttl').value)})}, 'Workload key issued.', result => {
    $('grant-purpose').value='';
    $('new-key').value = result.key;
    $('issued').hidden = false;
    $('new-key').focus();
  });
});
$('approve').addEventListener('click', () => {
  if (!currentPreview) return;
  const {id, approvalsRequired} = currentPreview;
  const multiple = approvalsRequired > 1;
  if (window.confirm(multiple ? 'Record your approval for this exact request?' : 'Approve this exact request for one use?')) {
    mutate(`/v1/approvals/${encodeURIComponent(id)}`, {method: 'POST'},
      multiple ? 'Approval recorded.' : 'Approved for one use.', () => {
        clearPreview();
        $('approvals').querySelector('h2').focus();
      });
  } else {
    notice('Approval cancelled. No decision was recorded.');
  }
});
$('deny').addEventListener('click', () => {
  if (!currentPreview) return;
  if (window.confirm('Deny this request and remove its preview?')) {
    mutate(`/v1/approvals/${encodeURIComponent(currentPreview.id)}`, {method: 'DELETE'}, 'Request denied.', () => { clearPreview(); $('approvals').querySelector('h2').focus(); });
  } else {
    notice('Denial cancelled. No decision was recorded.');
  }
});
$('close-preview').addEventListener('click', () => clearPreview(true));
$('dismiss').addEventListener('click', () => {
  clearKey();
  ($('issue-button').disabled ? $('agent') : $('issue-button')).focus();
});
$('lock').addEventListener('click', () => session?.role ? signOut() : lock());
async function refreshInventory(message) {
  if (!session || busy) return;
  const context = session;
  clearPreview();
  try { await refresh(context); if (session === context) notice(message); }
  catch (error) { if (session === context) notice(error.message, true); }
}
$('refresh').addEventListener('click', () => refreshInventory('Inventory refreshed.'));
$('refresh-approvals').addEventListener('click', () => refreshInventory('Approval queue refreshed.'));
window.addEventListener('pagehide', () => lock(false));
if (desktop) window.addEventListener('focus', async () => {
  const context = session;
  if (!isDesktopSession(context?.key) || $('lock').disabled) return;
  try {
    const signal = AbortSignal.any([context.controller.signal, AbortSignal.timeout(5000)]);
    await api(context, '/v1/auth/session', {}, {signal});
  } catch (error) {
    if (session === context && (error.status === 401 || error.status === 403)) {
      lock(false);
      notice('Desktop session ended. Sign in again.', true);
    }
  }
});

// Account and policy controls share the same in-memory session as the workload console.
let authMode = null;
let draft = null;
let signingIn = false;
let savingRules = false;
let ssoEnabled = false;
let validatedRules = null;
let draftDirty = false;
let restoreRevision = null;
let historyCursor = null;
let auditCursor = null;
let auditEvents = [];
let auditGeneration = 0;

function element(tag, text) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  return node;
}
function field(name, control) {
  const label = element('label');
  label.append(element('span', name), control);
  return label;
}
function choice(values, current) {
  const control = element('select');
  for (const value of values) {
    const option = element('option', value);
    option.value = value;
    control.append(option);
  }
  control.value = current;
  return control;
}
function textInput(type, autocomplete) {
  const input = element('input');
  input.type = type;
  if (autocomplete) input.autocomplete = autocomplete;
  return input;
}

const sendJson = (method, body) => ({method, body: JSON.stringify(body)});

async function showAuth() {
  const panel = $('auth-panel');
  panel.hidden = false;
  panel.replaceChildren(element('p', 'Checking console setup…'));
  $('unlock').hidden = true;
  try {
    const state = await api(null, '/v1/auth/status');
    authMode = state.mode;
    if (authMode === 'manager') {
      await connectConsole({key:state.binding, role:state.role, username:state.username,
        localAccount:false, controller:new AbortController()});
      return;
    }
    registrationPending = Boolean(state.local_setup);
    if (authMode !== 'setup') registrationGrant = '';
    if (!['legacy', 'setup', 'login'].includes(authMode)) throw new Error('Unexpected setup status.');
    ssoEnabled = Boolean(state.sso);
    panel.hidden = authMode === 'legacy';
    $('unlock').hidden = authMode !== 'legacy';
    if (authMode !== 'legacy') renderAuth();
  } catch (error) {
    authMode = null;
    panel.replaceChildren(element('p', 'Could not load console setup.'), button('Retry', showAuth));
    panel.hidden = false;
    notice(error.message, true);
  }
}

function renderAuth() {
  const panel = $('auth-panel');
  panel.replaceChildren();
  const setup = authMode === 'setup';
  const localSetup = setup && Boolean(registrationGrant);
  if (setup && registrationPending && !localSetup) {
    panel.append(
      element('h2', 'Finish local owner setup'),
      element('p', 'Open the Gateway setup launcher from the installer to create your username and password.'),
      button('Check setup status', showAuth),
    );
    return;
  }
  const form = element('form');
  form.className = 'auth-form';
  const user = textInput('text', 'username');
  const password = textInput('password', setup ? 'new-password' : 'current-password');
  const bootstrap = textInput('password', 'off');
  user.required = password.required = bootstrap.required = true;
  user.maxLength = 64;
  password.maxLength = setup ? 512 : 1024;
  if (setup) {
    password.minLength = 12;
    user.pattern = '[A-Za-z0-9_.\\-]+';
  }
  panel.append(element('h2', setup ? 'Create the first owner account' : 'Sign in'));
  if (localSetup) {
    panel.append(element('p', 'Choose a username and a password of at least 12 characters.'));
    form.append(field('Username', user), field('Password', password));
  } else if (setup) {
    panel.append(element('p', 'Use the one-time enrollment code from the gateway host to create your owner username and password. The owner can manage gateway policy, users, and credentials. After enrollment, sign in with those credentials; the code is not a login or recovery credential.'));
    const help = element('p', 'Use a password of at least 12 characters.');
    help.id = 'setup-help';
    password.setAttribute('aria-describedby', help.id);
    const guide = element('details');
    guide.className = 'auth-guide';
    const userPath = element('code', '$HOME/.soulsteads/gateway/bootstrap-key');
    const systemPath = element('code', '/etc/soulsteads/gateway/bootstrap-key');
    const personal = element('p');
    personal.append('User install: ', userPath);
    const system = element('p');
    system.append('System install: ', systemPath);
    const configured = element('p');
    configured.append('Manual setup: use the value supplied by ', element('code', 'GATEWAY_ADMIN_KEY_FILE'), ' or ', element('code', 'GATEWAY_ADMIN_KEY'), '.');
    guide.append(element('summary', 'Where to find the enrollment code'), personal, system, configured,
      element('p', 'The bootstrap-key file contains the enrollment code. Open it in a private terminal on the gateway host. A system install requires administrator access.'));
    form.append(field('One-time enrollment code', bootstrap), guide, field('Username', user), field('Password', password), help);
  } else {
    form.append(field('Username', user), field('Password', password));
  }
  const submit = element('button', setup ? 'Create account' : 'Sign in');
  submit.type = 'submit';
  form.append(submit);
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (signingIn || session) return;
    signingIn = submit.disabled = true;
    const secret = localSetup ? registrationGrant : bootstrap.value;
    const body = {username: user.value, password: password.value};
    password.value = bootstrap.value = '';
    try {
      const operation = localSetup ? 'local-setup' : setup ? 'setup' : 'login';
      const result = await api(setup ? {key: secret} : null, `/v1/auth/${operation}`,
        {...sendJson('POST', body), headers:desktopHeaders});
      registrationGrant = '';
      authMode = 'login';
      const ctx = {key: (desktop && result.desktop_session) || result.token, role: result.role,
        username: result.username, localAccount: true, controller: new AbortController()};
      await connectConsole(ctx);
      if (session !== ctx) return;
      $('auth-panel').replaceChildren();
      if (setup) {
        notice('Owner account created. Use the dashboard to review agent access and gateway policy.');
        const status = await api(ctx, '/v1/auth/status').catch(() => null);
        if (status && session === ctx) ssoEnabled = status.sso;
      }
    } catch (error) {
      if (setup && !session && error.status === 409) {
        registrationGrant = '';
        await showAuth();
        if (authMode === 'login') {
          notice('The owner account is ready. Sign in with your owner username and password.');
          panel.querySelector('[autocomplete="username"]')?.focus();
        }
      } else if (setup && !session && error.status === 401) {
        if (localSetup) {
          registrationGrant = '';
          await showAuth();
          notice('This setup link expired. Open the current launcher or use the setup code from the Gateway host.', true);
        } else {
          notice('Enter the one-time enrollment code from the Gateway host and try again.', true);
          bootstrap.focus();
        }
      } else {
        notice(error.message, true);
      }
    } finally {
      signingIn = submit.disabled = false;
    }
  });
  panel.append(form);
  if (localSetup) user.focus();
  if (ssoEnabled && !setup) {
    const sso = button('Sign in with SSO', async () => {
      if (signingIn || session) return;
      signingIn = sso.disabled = true;
      try {
        const result = await api(null, '/v1/auth/sso', {method: 'POST', headers: {'X-Soulsteads-SSO-Request': '1'}});
        const ctx = {key: result.token, role: result.role, username: result.username, controller: new AbortController()};
        await connectConsole(ctx);
        if (session === ctx) panel.replaceChildren();
      } catch (error) {
        const message = error.status === 401 ? 'Open the console through the organization’s SSO address.'
          : error.status === 403 ? 'This identity is not assigned a gateway role. Contact your gateway administrator.'
          : error.message;
        notice(message, true);
      } finally { signingIn = sso.disabled = false; }
    });
    sso.classList.add('controls');
    panel.insertBefore(sso, form);
  }
}

function resetPasswordChange() {
  $('password-change-form').reset();
  $('password-change-status').textContent = '';
  for (const control of $('password-change-form').elements) control.disabled = false;
}

$('open-password-change').addEventListener('click', () => {
  if (!session?.localAccount || $('password-change').open) return;
  resetPasswordChange();
  $('password-change').showModal();
});
$('cancel-password').addEventListener('click', () => $('password-change').close());
$('password-change').addEventListener('cancel', event => {
  if ($('save-password').disabled) event.preventDefault();
});
$('password-change').addEventListener('close', () => {
  if (!$('password-change').open) resetPasswordChange();
});
$('password-change-form').addEventListener('submit', async event => {
  event.preventDefault();
  const ctx = session;
  if (!ctx?.localAccount || !$('password-change').open || $('save-password').disabled) return;
  const form = event.currentTarget;
  const status = $('password-change-status');
  const current = $('current-password').value;
  const next = $('new-password').value;
  if (next !== $('confirm-password').value) {
    status.textContent = 'New passwords do not match.';
    return;
  }
  const encoder = new TextEncoder();
  if (encoder.encode(next).length < 12) {
    status.textContent = 'The new password must be at least 12 bytes.';
    return;
  }
  if ([current, next].some(value => encoder.encode(value).length > 1024)) {
    status.textContent = 'Each password must be at most 1024 bytes.';
    return;
  }
  resetPasswordChange();
  for (const control of form.elements) control.disabled = true;
  try {
    const signal = AbortSignal.any([ctx.controller.signal, AbortSignal.timeout(30_000)]);
    await api(ctx, '/v1/auth/password', sendJson('POST', {current_password: current, new_password: next}), {signal, expectStatus: 204});
    if (session !== ctx) return;
    lock(false);
    notice('Password changed. Sign in again.');
    $('auth-panel').querySelector('input')?.focus();
  } catch (error) {
    if (session !== ctx) return;
    if (error.status === 401 || !error.status || error.status >= 500) {
      lock(false);
      notice(error.status === 401 ? 'Your session ended. Sign in again.'
        : 'The Gateway did not confirm the password change. Sign in again to check which password works.', true);
      $('auth-panel').querySelector('input')?.focus();
    } else {
      status.textContent = error.status === 403
        ? 'Current password was not accepted, or your account is not eligible to change it.'
        : error.message;
    }
  } finally {
    if (session === ctx) {
      for (const control of form.elements) control.disabled = false;
      $('current-password').focus();
    }
  }
});

async function signOut() {
  const current = session;
  const key = current?.role ? current.key : null;
  if (authMode === 'manager') {
    try {
      await api({key}, '/v1/auth/session', {method:'DELETE'}, {expectStatus:204});
      location.replace('/console');
    } catch { notice('Could not confirm sign-out. Try again.', true); }
    return;
  }
  if (isDesktopSession(key)) {
    const control = $('lock');
    if (control.disabled) return;
    control.disabled = true;
    notice('Signing out…');
    try {
      await api({key}, '/v1/auth/session', {method: 'DELETE'}, {
        signal: AbortSignal.timeout(10_000), expectStatus: 204
      });
      if (session !== current) return;
      lock(false);
      notice('Signed out.');
      $('auth-panel').querySelector('button, input')?.focus();
    } catch (error) {
      if (session !== current) return;
      if (error.status === 401) {
        lock(false);
        notice('Desktop session ended. Sign in again.', true);
        $('auth-panel').querySelector('button, input')?.focus();
      } else {
        notice('Gateway could not confirm sign-out. Try again when the service is available.', true);
      }
    } finally {
      control.disabled = false;
      if (session === current) control.focus();
    }
    return;
  }
  lock(false);
  $('auth-panel').querySelector('button, input')?.focus();
  if (!key) return;
  try {
    await api({key}, '/v1/auth/session', {method: 'DELETE'});
    notice('Signed out.');
  } catch (_) {
    notice('The console was locked locally. The gateway did not confirm session revocation.', true);
  }
}

async function loadUsers(ctx) {
  if (ctx.role !== 'owner') return;
  const users = await api(ctx, '/v1/users');
  if (session !== ctx) return;
  const list = $('users');
  list.replaceChildren();
  for (const user of users) {
    const row = element('fieldset');
    row.className = 'user-row';
    const role = choice(['viewer', 'operator', 'owner'], user.role);
    const enabled = textInput('checkbox');
    enabled.checked = user.enabled;
    const password = textInput('password', 'new-password');
    password.minLength = 12;
    const update = button('Update user', async () => {
      if (session !== ctx || !window.confirm(`Apply account changes to ${user.username}? Existing sessions for this user will end.`)) return;
      update.disabled = true;
      const body = {role: role.value, enabled: enabled.checked};
      if (password.value) body.password = password.value;
      password.value = '';
      try {
        await api(ctx, `/v1/users/${encodeURIComponent(user.username)}`, sendJson('PATCH', body));
        if (session !== ctx) return;
        if (user.username === ctx.username) { lock(false); notice('Account updated. Sign in again.'); return; }
        await loadUsers(ctx);
        if (session === ctx) notice('Account updated.');
      } catch (error) { if (session === ctx) notice(error.message, true); }
      finally { update.disabled = false; }
    });
    row.append(element('legend', user.username), field('Role', role), field('Enabled', enabled), field('New password (optional)', password), update);
    list.append(row);
  }
}

$('user-form').addEventListener('submit', async event => {
  event.preventDefault();
  const ctx = session;
  if (ctx?.role !== 'owner') return;
  const form = event.currentTarget;
  const submit = form.querySelector('button[type=submit], button');
  if (submit.disabled) return;
  submit.disabled = true;
  const body = Object.fromEntries(new FormData(form));
  form.elements.password.value = '';
  try {
    await api(ctx, '/v1/users', sendJson('POST', body));
    if (session !== ctx) return;
    form.reset();
    await loadUsers(ctx);
    if (session === ctx) notice('User added.');
  } catch (error) { if (session === ctx) notice(error.message, true); }
  finally { submit.disabled = false; }
});

function renderRules(ctx) {
  const owner = ctx.role === 'owner';
  const editable = owner && !savingRules && restoreRevision === null;
  $('policy-agent-controls').hidden = !editable;
  $('validate-rules').hidden = $('save-rules').hidden = !owner;
  $('validate-rules').disabled = savingRules || !draft;
  $('save-rules').textContent = restoreRevision === null ? 'Apply policy' : 'Apply rollback';
  $('save-rules').disabled = savingRules || validatedRules !== JSON.stringify(draft);
  $('reload-rules').disabled = savingRules;
  $('restore').disabled = savingRules || !$('revision').options.length;
  $('revision').disabled = savingRules || !$('revision').options.length;
  const root = $('rule-agents');
  root.replaceChildren();
  const mode = $('default-mode');
  mode.disabled = !editable;
  mode.value = draft.default?.mode || 'none';
  function draw(name, set, scope) {
    const card = element('fieldset');
    card.className = 'rule-set';
    card.dataset.name = name;
    card.append(element('legend', name));
    if (scope) {
      const control = choice(['allowlist', 'denylist'], set.mode);
      control.disabled = !editable;
      control.addEventListener('change', () => { set.mode = control.value; invalidateDraft(); });
      card.append(field('Mode', control));
    }
    for (const [index, rule] of set.rules.entries()) {
      const row = element('div');
      row.className = 'rule-row';
      const action = choice(['allow', 'deny'], rule.action);
      const methods = textInput('text');
      const host = textInput('text');
      const path = textInput('text');
      action.disabled = methods.disabled = host.disabled = path.disabled = !editable;
      methods.placeholder = 'GET, PUT (blank = any)';
      host.maxLength = path.maxLength = 256;
      methods.value = rule.methods.join(', ');
      host.value = rule.host || '';
      path.value = rule.path || '';
      action.addEventListener('input', () => { rule.action = action.value; invalidateDraft(); });
      methods.addEventListener('input', () => { rule.methods = methods.value.split(',').map(v => v.trim().toUpperCase()).filter(Boolean); invalidateDraft(); });
      for (const [key, input] of [['host', host], ['path', path]]) input.addEventListener('input', () => {
        if (input.value) rule[key] = input.value;
        else delete rule[key];
        invalidateDraft();
      });
      row.append(field('Action', action), field('HTTP methods', methods), field('Host regex', host), field('Path regex', path));
      if (editable) row.append(button('Remove rule', () => {
        set.rules.splice(index, 1);
        invalidateDraft();
        renderRules(ctx);
        Array.from(root.querySelectorAll('.rule-set')).find(group => group.dataset.name === name)
          ?.querySelector('.rule-row select, button')?.focus();
      }));
      card.append(row);
    }
    if (!set.rules.length) card.append(element('p', 'No rules in this set.'));
    if (editable) {
      card.append(button('Add rule', () => {
        set.rules.push({action: 'allow', methods: []});
        invalidateDraft();
        renderRules(ctx);
        Array.from(root.querySelectorAll('.rule-set')).find(group => group.dataset.name === name)
          ?.querySelector('.rule-row:last-of-type select')?.focus();
      }));
      if (scope) card.append(button('Remove agent policy', () => { delete draft.agents[scope]; invalidateDraft(); renderRules(ctx); $('add-agent').focus(); }));
    }
    root.append(card);
  }
  if (draft.default) draw('Global default', draft.default);
  for (const [name, set] of Object.entries(draft.agents)) draw(`Agent: ${name}`, set, name);
  const agent = $('rules-agent');
  agent.replaceChildren();
  for (const item of data?.agents || []) {
    if (Object.hasOwn(draft.agents, item.name)) continue;
    const option = element('option', item.name); option.value = item.name; agent.append(option);
  }
  agent.disabled = !editable || !agent.options.length;
  $('add-agent').disabled = agent.disabled;
}

async function loadRules(ctx) {
  const document = await api(ctx, '/v1/rules');
  if (session !== ctx) return;
  setDraft(document);
  renderRules(ctx);
  if (ctx.role === 'owner') await loadHistory(ctx, true);
  if (session !== ctx) return;
  $('rules-status').textContent = `Policy revision ${draft.revision}${ctx.role === 'owner' ? '' : ' · read-only'}.`;
}

$('default-mode').addEventListener('change', () => {
  if (!draft || session?.role !== 'owner' || savingRules) return;
  const value = $('default-mode').value;
  if (value === 'none') {
    if (draft.default?.rules.length && !window.confirm('Remove the global rule set from the draft?')) { renderRules(session); return; }
    draft.default = null;
  } else if (draft.default) draft.default.mode = value;
  else draft.default = {mode: value, rules: []};
  invalidateDraft();
  renderRules(session);
});
$('add-agent').addEventListener('click', () => {
  if (!draft || session?.role !== 'owner' || savingRules || !$('rules-agent').value) return;
  const name = $('rules-agent').value;
  draft.agents[name] = {mode: 'denylist', rules: []};
  invalidateDraft();
  renderRules(session);
  Array.from($('rule-agents').querySelectorAll('.rule-set'))
    .find(group => group.dataset.name === `Agent: ${name}`)
    ?.querySelector('select')?.focus();
});
$('reload-rules').addEventListener('click', async () => {
  const ctx = session;
  if (!ctx || savingRules || (ctx.role === 'owner' && !window.confirm('Reload saved rules and discard this draft?'))) return;
  try { await loadRules(ctx); }
  catch (error) { if (session === ctx) $('rules-status').textContent = error.message; }
});
function setDraft(document, restore = null, revision = document.revision) {
  draft = {revision, default: document.default, agents: Object.assign(Object.create(null), document.agents)};
  restoreRevision = restore;
  draftDirty = restore !== null;
  validatedRules = null;
  $('rule-impact').replaceChildren();
}

function invalidateDraft() {
  draftDirty = true;
  validatedRules = null;
  $('save-rules').disabled = true;
  $('rule-impact').replaceChildren();
  $('rules-status').textContent = `Draft based on revision ${draft.revision}.`;
}

async function loadHistory(ctx, reset = false) {
  const before = reset ? draft.revision : historyCursor;
  const revisions = before > 0 ? await api(ctx, `/v1/rules/history?before=${before}`) : [];
  if (session !== ctx) return;
  if (reset) $('revision').replaceChildren();
  for (const revision of revisions) {
    $('revision').append(new Option(`Revision ${revision}`, revision));
  }
  if (revisions.length < 50 && draft.revision > 0) $('revision').append(new Option('Revision 0 · initial policy', 0));
  historyCursor = revisions.at(-1);
  $('policy-history').hidden = !$('revision').options.length;
  $('revision').disabled = !$('revision').options.length;
  $('restore').disabled = !$('revision').options.length;
  $('older-revisions').hidden = revisions.length < 50;
}

$('older-revisions').addEventListener('click', async () => {
  const ctx = session;
  $('older-revisions').disabled = true;
  try { await loadHistory(ctx); }
  catch (error) { if (session === ctx) $('rules-status').textContent = error.message; }
  finally { if (session === ctx) $('older-revisions').disabled = false; }
});

$('restore').addEventListener('click', async () => {
  const ctx = session;
  if (!draft || ctx?.role !== 'owner' || savingRules) return;
  if (draftDirty) {
    if (!window.confirm('Replace the current draft with the selected revision?')) return;
  }
  const revision = Number($('revision').value);
  savingRules = true;
  renderRules(ctx);
  $('rules-status').textContent = `Loading revision ${revision}…`;
  try {
    const result = await api(ctx, `/v1/rules/history/${revision}`);
    if (session !== ctx) return;
    setDraft(result, revision, draft.revision);
    $('rules-status').textContent = `Rollback draft for revision ${revision}. Validate before applying.`;
  } catch (error) {
    if (session === ctx) $('rules-status').textContent = error.message;
  } finally {
    if (session === ctx) {
      savingRules = false;
      renderRules(ctx);
      $('validate-rules').focus();
    }
  }
});

$('validate-rules').addEventListener('click', async () => {
  const ctx = session;
  if (!draft || ctx?.role !== 'owner' || savingRules) return;
  const candidate = JSON.stringify(draft);
  $('validate-rules').disabled = true;
  $('rule-impact').replaceChildren();
  try {
    const changes = await api(ctx, '/v1/rules/validate', {method: 'POST', body: candidate});
    if (session !== ctx || candidate !== JSON.stringify(draft)) return;
    validatedRules = candidate;
    $('save-rules').disabled = false;
    $('rules-status').textContent = changes.length
      ? `Draft validated. Request rules change for ${changes.length} agent operations.`
      : 'Draft validated. No change in route permissions from request rules.';
    if (changes.length) list('rule-impact', changes, '', change => row(
      `${change.agent} · ${change.operation}`,
      [change.rules_permit ? 'Permitted by request rules' : 'Blocked by request rules',
        change.consequential && describeGovernance(change.consequential)].filter(Boolean).join(' · ')
    ));
  } catch (error) {
    if (session !== ctx) return;
    validatedRules = null;
    $('save-rules').disabled = true;
    $('rules-status').textContent = error.message;
  } finally { if (session === ctx) $('validate-rules').disabled = false; }
});

$('save-rules').addEventListener('click', async () => {
  const ctx = session;
  if (!draft || ctx?.role !== 'owner' || savingRules || validatedRules !== JSON.stringify(draft)
      || !window.confirm('Apply this policy now, including to keys already issued?')) return;
  savingRules = true;
  renderRules(ctx);
  const rollback = restoreRevision;
  const path = rollback === null ? '/v1/rules' : `/v1/rules/rollback/${rollback}`;
  const request = rollback === null ? {method: 'PUT', body: validatedRules}
    : sendJson('POST', {expected_revision: draft.revision});
  try {
    const result = await api(ctx, path, request);
    if (session !== ctx) return;
    setDraft(result);
    $('rules-status').textContent = rollback === null
      ? `Policy applied as revision ${result.revision}.`
      : `Revision ${rollback} restored as revision ${result.revision}.`;
    const refreshed = await Promise.allSettled([refresh(ctx), loadHistory(ctx, true)]);
    if (session === ctx && refreshed.some(item => item.status === 'rejected')) {
      notice('Policy applied. Some console data could not be refreshed.', true);
    }
  } catch (error) {
    if (session === ctx) {
      if (error.status === 409) invalidateDraft();
      $('rules-status').textContent = error.message;
    }
  } finally {
    if (session === ctx) { savingRules = false; renderRules(ctx); $('validate-rules').focus(); }
  }
});

async function loadProviders(ctx) {
  if (ctx?.role !== 'owner') return;
  const providers = await api(ctx, '/v1/providers');
  if (session !== ctx) return;
  $('provider-status').textContent = '';
  for (const kind of ['oauth', 'web']) {
    list(`${kind}-providers`, providers[kind], 'No configured connections.', item => {
      const label = item.enrolled ? (kind === 'oauth' ? 'Revoke' : 'Disable') : 'Enroll';
      const control = button(label, async () => {
        if (session !== ctx || (item.enrolled && !window.confirm(`${label} ${item.name}?`))) return;
        control.disabled = true;
        const path = `/v1/providers/${kind}/${encodeURIComponent(item.name)}`;
        try {
          if (kind === 'oauth' && !item.enrolled) {
            const result = await api(ctx, `${path}/begin`, {method: 'POST'});
            if (session !== ctx || !control.isConnected) return;
            const url = new URL(result.authorization_url);
            if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Invalid provider authorization URL.');
            const link = element('a', 'Continue to provider (opens a new tab)');
            link.href = url.href;
            link.target = '_blank';
            link.rel = 'noopener noreferrer';
            control.replaceWith(link);
            link.focus();
            $('provider-status').textContent = 'Complete authorization in the provider tab, then refresh enrollments.';
            return;
          }
          await api(ctx, path, {method: item.enrolled ? 'DELETE' : 'POST'});
          if (session !== ctx) return;
          await loadProviders(ctx);
          if (session === ctx) {
            $('provider-status').textContent = `${item.name} ${item.enrolled ? 'disconnected' : 'enrolled'}.`;
            $('refresh-providers').focus();
          }
        } catch (error) { if (session === ctx) $('provider-status').textContent = error.message; }
        finally { control.disabled = false; }
      }, item.enrolled ? 'danger' : 'secondary');
      return row(item.name, item.enrolled ? 'Enrolled' : 'Awaiting enrollment', control);
    });
  }
}

$('refresh-providers').addEventListener('click', async () => {
  const ctx = session;
  try {
    await loadProviders(ctx);
    if (session === ctx) $('provider-status').textContent = 'Enrollment status refreshed.';
  } catch (error) { if (session === ctx) $('provider-status').textContent = error.message; }
});

let autofillGeneration = 0;
const autofillPath = '/v1/providers/autofill';

async function loadAutofill(ctx, focusRoute = null) {
  if (ctx?.role !== 'owner') return;
  const generation = ++autofillGeneration;
  const {routes} = await api(ctx, autofillPath);
  if (session !== ctx || generation !== autofillGeneration) return;
  let focusControl;
  list('autofill-routes', routes, 'No configured credential autofill operations.', item => {
    const label = item.enabled ? 'Disable autofill' : 'Enable autofill';
    const control = button(label, () => updateAutofill(ctx, item, control), item.enabled ? 'danger' : 'secondary');
    if (focusRoute === item.name) focusControl = control;
    return row(
      `${item.method} · ${item.name}`,
      `${item.host} · ${item.authentication} · ${item.enabled ? 'Enabled' : 'Disabled'}`,
      control
    );
  });
  focusControl?.focus();
  $('autofill-status').textContent = '';
}

async function updateAutofill(ctx, item, control) {
  if (session !== ctx || control.disabled) return;
  control.disabled = true;
  const status = $('autofill-status');
  status.textContent = `Updating ${item.name}…`;
  try {
    await api(ctx, `${autofillPath}/${encodeURIComponent(item.name)}`, sendJson('PUT', {
      enabled: !item.enabled, binding: item.binding, revision: item.revision
    }));
  } catch (error) {
    if (session !== ctx) return;
    if (error.status === 409) {
      try { await loadAutofill(ctx, item.name); } catch { /* The owner can retry refresh. */ }
    }
    if (session === ctx) {
      control.disabled = false;
      status.textContent = error.status === 409 ? 'Autofill settings changed. Check the current settings before retrying.' : error.message;
    }
    return;
  }
  if (session !== ctx) return;
  const message = `Autofill ${item.enabled ? 'disabled' : 'enabled'} for ${item.name}.`;
  try {
    await loadAutofill(ctx, item.name);
    if (session === ctx) status.textContent = message;
  } catch (error) {
    if (session === ctx) status.textContent = `${message} Refresh autofill to see the updated state.`;
  }
}

$('refresh-autofill').addEventListener('click', async () => {
  const ctx = session;
  try {
    await loadAutofill(ctx);
    if (session === ctx) $('autofill-status').textContent = 'Autofill settings refreshed.';
  } catch (error) {
    if (session === ctx) $('autofill-status').textContent = error.message;
  }
});

async function loadAudit(ctx, next = false) {
  if (ctx?.role !== 'owner') return;
  const generation = ++auditGeneration;
  $('audit-next').disabled = true;
  try {
    const page = next ? `&before=${auditCursor}` : '';
    const data = await api(ctx, `/v1/audit?order=desc&limit=100${page}`);
    if (session !== ctx || generation !== auditGeneration) return;
    auditEvents = next ? [...auditEvents, ...data.events] : data.events;
    auditCursor = data.next_before ?? null;
    list('audit-list', auditEvents, 'No audit events.', entry => row(
      `${entry.action} · ${entry.status === 0 ? 'Intent' : entry.status}`,
      `${new Date(entry.timestamp * 1000).toISOString()} · ${entry.actor} · ${entry.resource} · ${entry.request_id}${entry.version ? ' · ' + entry.version : ''}`
    ));
    $('audit-status').textContent = `${auditEvents.length} events loaded.`;
    $('audit-next').hidden = auditCursor === null;
  } finally { if (generation === auditGeneration) $('audit-next').disabled = false; }
}

async function auditClick(next) {
  const ctx = session;
  try { await loadAudit(ctx, next); }
  catch (error) { if (session === ctx) $('audit-status').textContent = error.message; }
}

$('audit-reload').addEventListener('click', () => auditClick(false));
$('audit-next').addEventListener('click', () => auditClick(true));
$('audit-export').addEventListener('click', async () => {
  const ctx = session;
  const control = $('audit-export');
  if (ctx?.role !== 'owner') return;
  control.disabled = true;
  try {
    let after = 0;
    let count = 0;
    const lines = [];
    do {
      const data = await api(ctx, `/v1/audit?after=${after}&limit=100`);
      if (session !== ctx) return;
      lines.push(data.events.map(entry => JSON.stringify(entry) + '\n').join(''));
      count += data.events.length;
      after = data.next_after;
    } while (after !== null);
    const href = URL.createObjectURL(new Blob(lines, {type: 'application/x-ndjson'}));
    const link = element('a');
    link.href = href;
    link.download = 'soulsteads-audit.jsonl';
    link.click();
    setTimeout(() => URL.revokeObjectURL(href), 1000);
    $('audit-status').textContent = `Exported ${count} events.`;
  } catch (error) { if (session === ctx) $('audit-status').textContent = error.message; }
  finally { control.disabled = false; }
});

async function initializeAuth() {
  if (desktop && !registrationGrant) {
    try {
      const result = await api(null, '/v1/auth/session', {headers:desktopHeaders, signal:AbortSignal.timeout(5000)});
      if (isDesktopSession(result?.desktop_session)) {
        authMode = 'login';
        const ctx = {key:result.desktop_session, role:result.role, username:result.username,
          localAccount:true, controller:new AbortController()};
        await connectConsole(ctx);
        if (session === ctx) {
          const status = await api(null, '/v1/auth/status').catch(() => null);
          if (status && session === ctx) ssoEnabled = status.sso;
          return;
        }
      }
    } catch (_) { /* The service may have restarted or the saved session expired. */ }
  }
  await showAuth();
}
window.addEventListener('DOMContentLoaded', initializeAuth, {once: true});
