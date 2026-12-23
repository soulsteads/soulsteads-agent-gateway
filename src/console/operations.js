'use strict';
let receiptsGeneration = 0;
let receiptCursor = null;
let receiptRows = [];

function resetReceipts() {
  receiptsGeneration++;
  receiptCursor = null;
  receiptRows = [];
  $('receipts-list').replaceChildren();
  $('receipts-status').textContent = '';
  $('receipts-next').hidden = true;
  $('receipts-filter').value = 'uncertain';
}

function receiptItem(ctx, entry) {
  const detail = [entry.agent, entry.id, entry.state.replaceAll('_', ' '), entry.status,
    entry.evidence && 'Evidence ' + entry.evidence].filter(Boolean).join(' · ');
  const item = row(entry.route, detail);
  if (entry.state !== 'uncertain') return item;
  const panel = document.createElement('details');
  panel.append(element('summary', 'Reconcile'));
  const form = document.createElement('form');
  const evidence = document.createElement('input');
  evidence.required = true;
  evidence.maxLength = 128;
  evidence.pattern = '[A-Za-z0-9_./\\-]+';
  const outcome = choice(['Confirmed applied', 'Confirmed no effect']);
  outcome.prepend(new Option('Unknown — leave unresolved', '', true, true));
  outcome.required = true;
  const save = element('button','Record resolution');
  let saving = false;
  let conflict = false;
  const confirmed = () => ['Confirmed applied', 'Confirmed no effect'].includes(outcome.value);
  const update = () => { save.disabled = saving || conflict || !confirmed() || !evidence.validity.valid; };
  outcome.addEventListener('change', update);
  evidence.addEventListener('input', update);
  form.append(
    element('p', 'Use independent provider evidence tied to this exact operation. The resource’s current state alone may not prove what happened. If evidence is unavailable or conflicting, leave the receipt uncertain; do not retry the mutation.'),
    field('Provider outcome', outcome), field('Evidence reference', evidence), save
  );
  update();
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (session !== ctx || !confirmed() || !form.reportValidity() || saving || conflict) return;
    saving = true;
    update();
    try {
      const path = [entry.agent,entry.id].map(encodeURIComponent).join('/');
      await api(ctx, '/v1/operations/' + path + '/resolution', sendJson('POST', {
        applied: outcome.value === 'Confirmed applied', evidence: evidence.value
      }));
      if (session === ctx) await loadReceipts(ctx);
      if (session === ctx) $('receipts-status').textContent = 'Resolution recorded.';
    } catch (error) {
      if (session !== ctx) return;
      conflict = error.status === 409;
      $('receipts-status').textContent = conflict
        ? 'The receipt changed. Refresh receipts and inspect the recorded outcome before trying again.'
        : error.message;
    } finally { saving = false; update(); }
  });
  panel.append(form);
  item.firstChild.append(panel);
  return item;
}

async function loadReceipts(ctx, more = false) {
  if (!['owner','operator'].includes(ctx?.role)) return;
  const generation = ++receiptsGeneration;
  const query = new URLSearchParams();
  if ($('receipts-filter').value) query.set('state',$('receipts-filter').value);
  if (more && receiptCursor !== null) query.set('before',receiptCursor);
  const result = await api(ctx,'/v1/operations?' + query);
  if (ctx !== session || generation !== receiptsGeneration) return;
  receiptRows = more ? receiptRows.concat(result.operations) : result.operations;
  receiptCursor = result.next_before;
  list('receipts-list',receiptRows,'No matching operations.',item => receiptItem(ctx,item));
  $('receipts-next').hidden = receiptCursor === null;
  $('receipts-status').textContent = '';
}

function refreshReceipts(more) {
  const ctx = session;
  loadReceipts(ctx,more).catch(error => { if (session === ctx) $('receipts-status').textContent = error.message; });
}
$('receipts-filter').addEventListener('change', () => refreshReceipts(false));
$('receipts-refresh').addEventListener('click', () => refreshReceipts(false));
$('receipts-next').addEventListener('click', () => refreshReceipts(true));
