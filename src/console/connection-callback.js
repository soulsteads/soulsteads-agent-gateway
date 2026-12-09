'use strict';
const parameters = new URLSearchParams(location.search);
history.replaceState(null, '', location.pathname);
const statusMessage = document.getElementById('callback-status');
const state = parameters.get('state');
const code = parameters.get('code');
const issuer = parameters.get('iss');
const providers = {
  '/console/connections/callback': ['google', 'https://accounts.google.com'],
  '/console/connections/facebook/callback': ['facebook', 'https://www.facebook.com'],
  '/console/connections/instagram/callback': ['instagram', 'https://www.instagram.com']
};
const [provider, expectedIssuer] = providers[location.pathname] ?? [];
if (!provider || !state || !/^[A-Za-z0-9_-]{43}$/.test(state)
    || (issuer !== null && issuer !== expectedIssuer)) {
  statusMessage.textContent = 'This authorization response could not be matched to a pending connection.';
} else {
  const channel = new BroadcastChannel(`gateway-connection-${state}`);
  channel.postMessage({state, provider, code: parameters.has('error') ? null : code});
  statusMessage.textContent = 'Return to the Connections page to check authorization status.';
}
