'use strict';
let connectedAccountsChannel = null;
let connectedAccountsGeneration = 0;
// Undefined is loading, null is unavailable, and [] is a verified empty inventory.
let connectedGrantInventory;
const connectionProviders = {
  google: {
    label: 'Gmail',
    url: 'https://accounts.google.com/o/oauth2/v2/auth'
  },
  facebook: {
    label: 'Facebook Page',
    url: 'https://www.facebook.com/v25.0/dialog/oauth'
  },
  instagram: {
    label: 'Instagram',
    url: 'https://www.instagram.com/oauth/authorize'
  }
};

function clearConnectedAccounts() {
  connectedAccountsGeneration++;
  connectedGrantInventory = undefined;
  connectedAccountsChannel?.close();
  connectedAccountsChannel = null;
  $('connection-callback-link').replaceChildren();
  $('connected-account-list').replaceChildren();
  $('connection-status').textContent = '';
  $('connect-providers').replaceChildren();
}

async function beginConnectedAccount(ctx, provider, reconnect = null) {
  const status = $('connection-status');
  try {
    const pending = await api(ctx, `/v1/connections/${provider}/begin`, {
      method: 'POST', body: JSON.stringify({reconnect})
    });
    if (session !== ctx) return;
    const url = new URL(pending.authorization_url);
    const state = url.searchParams.get('state');
    const details = connectionProviders[provider];
    if (`${url.origin}${url.pathname}` !== details.url || url.username || url.password
        || !state || !/^[A-Za-z0-9_-]{43}$/.test(state)) {
      throw new Error('Invalid provider authorization URL.');
    }
    connectedAccountsChannel?.close();
    const channel = new BroadcastChannel(`gateway-connection-${state}`);
    connectedAccountsChannel = channel;
    const link = element('a', `Continue to ${details.label} (opens a new tab)`);
    link.href = url.href;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    $('connection-callback-link').replaceChildren(link);
    link.focus();
    status.textContent = 'Choose the account you want to connect in the provider tab.';
    channel.addEventListener('message', async ({data}) => {
      if (session !== ctx || connectedAccountsChannel !== channel || data?.state !== state || data?.provider !== provider) return;
      channel.close();
      connectedAccountsChannel = null;
      $('connection-callback-link').replaceChildren();
      try {
        const result = await api(ctx, `/v1/connections/${provider}/finish`, {
          method: 'POST', body: JSON.stringify({state, code: data.code})
        });
        if (session !== ctx) return;
        if (provider === 'facebook' && result.selection) {
          selectFacebookPage(ctx, result);
          return;
        }
        await loadConnectedAccounts(ctx);
        if (session === ctx) status.textContent = `${details.label} connected. Choose which workloads can use it.`;
      } catch (error) {
        if (session === ctx) status.textContent = data.code ? error.message : 'Authorization was declined or cancelled.';
      }
    });
  } catch (error) {
    if (session === ctx) status.textContent = error.message;
  }
}

function selectFacebookPage(ctx, result) {
  const select = element('select');
  select.id = 'facebook-page';
  for (const page of result.pages) {
    const option = element('option', `${page.name} · ${page.id}`);
    option.value = page.id;
    select.append(option);
  }
  const label = element('label', 'Facebook Page');
  label.htmlFor = select.id;
  const connect = button('Connect Page', async () => {
    if (session !== ctx) return;
    connect.disabled = true;
    try {
      await api(ctx, '/v1/connections/facebook/select', {
        method: 'POST', body: JSON.stringify({selection: result.selection, page_id: select.value})
      });
      if (session !== ctx) return;
      $('connection-callback-link').replaceChildren();
      await loadConnectedAccounts(ctx);
      if (session === ctx) $('connection-status').textContent = 'Facebook Page connected. Choose which workloads can use it.';
    } catch (error) {
      if (session === ctx) $('connection-status').textContent = error.message;
    } finally { connect.disabled = false; }
  });
  $('connection-callback-link').replaceChildren(label, select, connect);
  $('connection-status').textContent = 'Choose one Page to connect.';
  select.focus();
}

async function loadConnectedAccounts(ctx) {
  if (ctx?.role !== 'owner' || session !== ctx) return;
  const generation = ++connectedAccountsGeneration;
  const current = () => session === ctx && connectedAccountsGeneration === generation;
  connectedGrantInventory = undefined;
  updateDashboardConnectionGrants();
  let result;
  try {
    result = await api(ctx, '/v1/connections');
  } catch (error) {
    if (!current()) return;
    connectedGrantInventory = null;
    updateDashboardConnectionGrants();
    throw error;
  }
  if (!current()) return;
  const providers = Object.keys(result.providers);
  $('connect-providers').replaceChildren(...providers.map(provider =>
    button(`Connect ${connectionProviders[provider].label}`, () => beginConnectedAccount(ctx, provider))));

  list('connected-account-list', result.connections,
    providers.length ? 'No connected accounts.' : 'Provider setup is required.', item => {
      const controls = element('div');
      controls.className = 'actions';
      const details = connectionProviders[item.provider];
      const configured = result.providers[item.provider];
      if (configured) controls.append(button('Reconnect', () => beginConnectedAccount(ctx, item.provider, item.id)));
      if (item.active) {
        controls.append(button('Disconnect', async () => {
          if (session !== ctx || !window.confirm(`Disconnect ${item.name}?`)) return;
          await connectionChange(ctx, `/v1/connections/${item.id}`, {method: 'DELETE'}, 'Account disconnected.');
        }, 'danger'));
      } else {
        controls.append(button('Retry grant removal', async () => {
          if (session !== ctx) return;
          await connectionChange(ctx, `/v1/connections/${item.id}`, {method: 'DELETE'}, 'Stored grant removed.');
        }));
      }
      if (item.active) controls.append(connectionPolicyEditor(ctx, item, configured?.agents ?? []));
      const state = !item.active ? 'Disconnected' : configured ? 'Connected' : 'Unavailable · provider setup required';
      return row(`${details.label} · ${item.name}`, `${state} · Connection ID ${item.id}`, controls);
    });
  if (!providers.length && !result.connections.length) {
    const guide = element('a', 'Set up connected accounts');
    guide.href = 'https://github.com/soulsteads/soulsteads-agent-gateway/blob/main/docs/connected-accounts.md';
    guide.target = '_blank';
    guide.rel = 'noopener noreferrer';
    const item = $('connected-account-list').firstElementChild;
    const details = element('div');
    details.append(element('strong', 'Provider setup is required.'),
      element('p', 'Configure a connected-account adapter in the Gateway host configuration, then refresh connections.'), guide);
    item.replaceChildren(icon('routes'), details);
  }
  connectedGrantInventory = result.connections;
  updateDashboardConnectionGrants();
}

function connectionPolicyEditor(ctx, item, eligible) {
  const editor = element('details');
  editor.append(element('summary', 'Configure access'), element('h3', item.policy.operation_label),
    element('p', item.policy.scope_help),
    element('p', 'A configured grant still requires a matching workload key and remains subject to gateway rules and approvals.'));
  const agents = element('ul');
  agents.className = 'items';
  for (const agent of [...new Set([...eligible, ...item.grants])].sort()) {
    const granted = item.grants.includes(agent);
    const available = eligible.includes(agent);
    const path = `/v1/connections/${encodeURIComponent(item.id)}/grants`;
    const controls = element('div');
    const result = element('div');
    const current = () => session === ctx && editor.isConnected;
    const preview = button(granted ? 'Preview removal' : 'Preview grant', async () => {
      if (!current() || preview.disabled) return;
      preview.disabled = true;
      result.replaceChildren();
      try {
        const draft = await api(ctx, `${path}/preview`, {
          method: 'POST', body: JSON.stringify({agent, operation: item.operation, allow: !granted}),
        });
        if (!current()) return;
        const label = allowed => allowed ? 'Configured' : 'Off';
        if (draft.before === draft.apply.allow) {
          result.append(element('p', 'No change to apply. Refresh connections for the current grant.'));
          return;
        }
        const apply = button('Apply change', async () => {
          if (!current() || apply.disabled) return;
          apply.disabled = preview.disabled = true;
          await connectionChange(ctx, path, {method: 'POST', body: JSON.stringify(draft.apply)},
            `Access ${draft.apply.allow ? 'granted to' : 'removed from'} ${agent}.`);
        });
        const cancel = button('Cancel preview', () => {
          if (apply.disabled) return;
          result.replaceChildren();
          preview.focus();
        });
        result.append(element('p', `${label(draft.before)} → ${label(draft.apply.allow)}`),
          element('p', `${agent} · ${draft.policy.operation_label} · ${item.name}`), apply, cancel);
        if (editor.open && !$('connections').hidden) apply.focus();
      } catch (error) {
        if (current()) $('connection-status').textContent = error.message;
      } finally {
        preview.disabled = false;
      }
    });
    controls.append(preview, result);
    agents.append(row(agent, granted ? (available ? 'Configured' : 'Configured · unavailable') : 'Off', controls));
  }
  if (agents.childElementCount) editor.append(agents);
  else editor.append(element('p', 'No eligible workloads for this operation.'));
  return editor;
}

async function connectionChange(ctx, path, options, message) {
  try {
    await api(ctx, path, options);
    if (session !== ctx) return;
    await loadConnectedAccounts(ctx);
    if (session === ctx) $('connection-status').textContent = message;
  } catch (error) {
    if (session !== ctx) return;
    try { await loadConnectedAccounts(ctx); } catch {}
    if (session === ctx) $('connection-status').textContent = error.message;
  }
}

$('refresh-connections').addEventListener('click', async () => {
  const ctx = session;
  try {
    await loadConnectedAccounts(ctx);
    if (session === ctx) $('connection-status').textContent = 'Connected accounts refreshed.';
  } catch (error) {
    if (session === ctx) $('connection-status').textContent = error.message;
  }
});
