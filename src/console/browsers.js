'use strict';

let browserGeneration = 0;
let changingBrowser = false;
const browserModes = {personal: 'Personal', fixed: 'Fixed site', inspect_only: 'Inspect only', signed_in_read: 'Signed-in read'};

function resetBrowsers() {
  browserGeneration++;
  changingBrowser = false;
  for (const id of ['browser-counts', 'browser-status', 'browser-grants', 'browser-policies']) $(id).replaceChildren();
}

// Review the closed response shape, not its configured permitted values or
// any returned data. Contracts have already been validated by Gateway.
function responseScope(contract) {
  function field(rule) {
    if (Array.isArray(rule)) return [...new Set(rule.map(value => typeof value))].join(' or ');
    if (rule.object) return fields(rule.object);
    return {items: field(rule.array.items), max_items: rule.array.max_items};
  }
  function fields(rules) {
    return Object.fromEntries(Object.entries(rules).map(([name, rule]) => [name, field(rule)]));
  }
  return contract ? JSON.stringify(fields(contract)) : 'Unavailable';
}

function browserPolicy(policy, editing = false) {
  const grid = element('dl');
  grid.className = 'browser-policy';
  const disabled = new Set(policy.disabled);
  function add(label, description, key) {
    const term = element('dt', label);
    if (key && editing) {
      const input = element('input');
      input.type = 'checkbox';
      input.value = key;
      input.defaultChecked = !disabled.has(key);
      const choice = element('label');
      choice.append(input, document.createTextNode(label));
      term.replaceChildren(choice);
    } else if (disabled.has(key)) {
      grid.append(term, element('dd', 'Disabled'));
      return false;
    }
    grid.append(term, element('dd', description));
    return true;
  }
  add('Browser', `${browserModes[policy.mode]} · ${policy.site_id}`);
  function reviewer(config) {
    return `${config.model} · ${config.endpoint} · block at ${config.threshold_percent}%`;
  }
  if (policy.action_review) {
    add('Operator task', policy.action_review.task);
    add('Before actions', reviewer(policy.action_review.reviewer));
    add('Local review inputs', policy.mode === 'personal'
      ? 'Task, site, control labels, typed text, destinations, searches and named operations. Publication bodies use route policies.'
      : 'Task, site, control labels and typed text.');
  }
  if (policy.page_review) {
    add('Before returning pages', reviewer(policy.page_review));
    if (policy.page_review.read_only_percent != null) {
      add('Read-only at ' + policy.page_review.read_only_percent + '%', 'Only snapshot and close remain available until this browser is closed.');
    }
    add('Local page inputs', 'Visible page text, roles and labels.');
  }
  if (policy.mode === 'personal') {
    for (const [name, url] of Object.entries(policy.pages)) add(`Page · ${name}`, url, `pages:${name}`);
    for (const [name, url] of Object.entries(policy.follow)) add(`Follow · ${name}`, url, `follow:${name}`);
    const search = policy.search;
    add('Search', search ? `${search.url} · ${search.parameter} must match ${search.query_pattern}` : 'Disabled', search && 'search');
    const publish = Object.entries(policy.publish);
    if (!publish.length) add('Publishing', 'Disabled');
    for (const [name, route] of publish) {
      const auth = route.vault_binding ? 'Vault · ' + route.authentication : route.authentication;
      if (!add(`Publish · ${name}`, `POST ${route.destination} · ${auth || 'Authentication unavailable'}`, `publish:${name}`)) continue;
      add('Allowed fields and values', JSON.stringify(route.request));
      add('Publishing response scope', responseScope(route.response));
    }
    const reads = Object.entries(policy.autofill);
    if (!reads.length) add('Vault reads', 'Disabled');
    for (const [name, route] of reads) {
      if (!add(`Vault · ${name}`, `GET ${route.destination}`, `autofill:${name}`)) continue;
      add('Vault response scope', responseScope(route.response));
    }
  } else if (policy.mode === 'signed_in_read') {
    add(policy.route, `GET ${policy.destination}`);
    add('Vault response scope', responseScope(policy.response));
  } else {
    add('Worker', policy.mode === 'fixed' ? 'Verify the start page and network restrictions on the worker host. Interaction is enabled.' : 'Only open, snapshot and close are available.');
  }
  return grid;
}

function browserEditor(agent, policy) {
  const form = element('form');
  const grid = browserPolicy(policy, true);
  const choices = [...grid.querySelectorAll('input')];
  const save = element('button', 'Save permissions');
  save.type = 'submit';
  save.className = 'primary';
  save.disabled = true;
  const count = element('span');
  const update = () => {
    const enabled = choices.filter(input => input.checked).length;
    count.textContent = `${enabled} of ${choices.length} enabled`;
    save.disabled = !choices.some(input => input.checked !== input.defaultChecked);
  };
  grid.addEventListener('change', update);
  update();
  const actions = element('div');
  actions.className = 'actions';
  actions.append(save, count);
  if (Object.keys(policy.follow).length) {
    form.append(element('p', 'Allowed directories can include pages you turn off for direct navigation.'));
  }
  form.append(grid, element('p', 'Saving revokes all active grants and pending requests for this agent.'), actions);
  form.addEventListener('submit', event => {
    event.preventDefault();
    if (save.disabled || !window.confirm(`Save permissions for ${agent} and revoke its browser access? A new request and approval will be required.`)) return;
    const disabled = choices.filter(input => !input.checked).map(input => input.value);
    changeBrowser('/v1/browser/policies/' + encodeURIComponent(agent),
      sendJson('PUT', {scope: policy.scope, disabled}), `Permissions saved for ${agent}. A new access request is required.`);
  });
  return form;
}

function browserGrant(item, policy) {
  const controls = element('div');
  controls.className = 'actions';
  const entry = element('li');
  const heading = element('div');
  heading.className = 'browser-heading';
  const badge = element('span', item.state === 'stale' ? 'Policy changed' : item.state);
  badge.className = 'badge ' + item.state;
  heading.append(element('strong', item.workload), badge, element('span', item.site_id));
  if (['active', 'pending'].includes(item.state)) {
    heading.append(element('span', 'Expires ' + new Date(item.expires_at * 1000).toLocaleString()));
  }
  entry.append(heading);
  const current = policy?.scope === item.scope;
  const review = element('details');
  review.append(element('summary', item.state === 'pending' ? 'Review request' : 'View access'));
  const pin = element('code', item.fingerprint);
  pin.className = 'certificate-fingerprint';
  review.append(element('p', 'Workload certificate SHA-256'), pin);
  if (current) review.append(browserPolicy(policy));
  else review.append(element('p', 'This policy has changed or was removed. Revoke the old grant before requesting access again.'));
  if (item.state === 'pending' && current) {
    const check = element('input');
    check.type = 'checkbox';
    const label = element('label');
    label.append(check, document.createTextNode(' I verified the certificate fingerprint and reviewed these permissions.'));
    const approve = button('Approve for 1 hour', () => decideBrowser(item, 'approve'), 'primary');
    approve.disabled = true;
    check.addEventListener('change', () => { approve.disabled = !check.checked; });
    review.append(label);
    controls.append(approve);
  }
  if (['pending', 'active', 'stale'].includes(item.state)) {
    const action = item.state === 'pending' ? 'Reject request' : 'Revoke access';
    controls.append(button(action, () => {
      if (window.confirm(`${action} for ${item.workload} on ${item.site_id}?`)) decideBrowser(item, 'revoke');
    }, 'danger'));
  }
  review.append(controls);
  entry.append(review);
  return entry;
}

async function loadBrowsers(context) {
  if (context?.role !== 'owner') return;
  const generation = ++browserGeneration;
  const [policies, grants] = await Promise.all([api(context, '/v1/browser/policies'), api(context, '/v1/browser/access')]);
  if (context !== session || generation !== browserGeneration) return;
  const configured = Object.entries(policies);
  const states = ['pending', 'active', 'stale', 'expired', 'revoked'];
  for (const item of grants) {
    if (item.state !== 'revoked' && item.expires_at * 1000 <= Date.now()) item.state = 'expired';
    if (['pending', 'active'].includes(item.state) && policies[item.workload]?.scope !== item.scope) item.state = 'stale';
  }
  grants.sort((a, b) => states.indexOf(a.state) - states.indexOf(b.state));
  const metrics = [['Pending review', grants.filter(g => g.state === 'pending').length],
    ['Active grants', grants.filter(g => g.state === 'active').length], ['Configured', configured.length]];
  $('browser-counts').replaceChildren(...metrics.map(([label, count]) => {
    const metric = element('div');
    metric.append(element('strong', count), element('span', label));
    return metric;
  }));
  list('browser-grants', grants, 'No browser access requests.', item => browserGrant(item, policies[item.workload]));
  list('browser-policies', configured, 'No browsers configured. Set GATEWAY_BROWSER_CONFIG on the Gateway host.', ([agent, policy]) => {
    const item = element('li');
    const details = element('details');
    const editable = policy.mode === 'personal' && Array.isArray(policy.disabled);
    details.append(element('summary', `${agent} · ${browserModes[policy.mode]} · ${policy.site_id}${editable ? ' · Edit permissions' : ''}`),
      editable ? browserEditor(agent, policy) : browserPolicy(policy));
    item.append(details);
    return item;
  });
  $('browser-status').textContent = '';
}

function decideBrowser(item, decision) {
  return changeBrowser('/v1/browser/access/' + encodeURIComponent(item.fingerprint),
    sendJson('POST', {revision: item.revision, decision}),
    decision === 'approve' ? `Access approved for ${item.workload}.` : `Access removed for ${item.workload}.`);
}

async function changeBrowser(path, options, message) {
  const context = session;
  if (context?.role !== 'owner' || changingBrowser) return;
  changingBrowser = true;
  const status = $('browser-status');
  let saved = false;
  try {
    await api(context, path, options);
    if (session !== context) return;
    saved = true;
    await loadBrowsers(context);
    if (session === context) {
      status.textContent = message;
      $('browser-refresh').focus();
    }
  } catch (error) {
    if (session === context) {
      $('browser-grants').replaceChildren();
      $('browser-counts').replaceChildren();
      $('browser-policies').replaceChildren();
      status.textContent = saved ? 'Changes saved. Refresh browsers to see the latest grants.'
        : error.message + ' Refresh browsers to check the current state.';
    }
  } finally {
    if (session === context) changingBrowser = false;
  }
}

$('browser-refresh').addEventListener('click', async () => {
  const context = session;
  try { await loadBrowsers(context); }
  catch (error) { if (context === session) $('browser-status').textContent = error.message; }
});
