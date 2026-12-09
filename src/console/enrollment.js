'use strict';

const workloadEnrollmentPath = '/v1/workload-enrollments';
const enrollmentStates = {pending: 'Pending', active: 'Active', expired: 'Expired', revoked: 'Revoked'};
let workloadEnrollmentGeneration = 0;
let currentEnrollmentReview = null;
let enrollmentReviewTrigger = null;
let changingEnrollment = false;

function clearEnrollmentReview(restoreFocus = false) {
  const trigger = enrollmentReviewTrigger;
  currentEnrollmentReview = enrollmentReviewTrigger = null;
  $('enrollment-review').hidden = true;
  $('enrollment-review-pin').textContent = '';
  $('enrollment-verified').value = '';
  if (restoreFocus && trigger?.isConnected) trigger.focus();
}

function resetWorkloadEnrollments() {
  workloadEnrollmentGeneration++;
  changingEnrollment = false;
  $('enrollment-controls').hidden = true;
  $('enrollment-controls').open = false;
  $('enrollment-list').replaceChildren();
  $('enrollment-status').textContent = '';
  clearEnrollmentReview();
}

function renderEnrollmentReview(item, trigger) {
  currentEnrollmentReview = item;
  enrollmentReviewTrigger = trigger;
  $('enrollment-review-title').textContent = `Review ${item.agent}`;
  $('enrollment-review-pin').textContent = item.fingerprint;
  $('enrollment-verified').value = '';
  $('enrollment-review').hidden = false;
  $('enrollment-review-title').focus();
}

async function loadWorkloadEnrollments(context, focusPin = null) {
  if (context?.role !== 'owner') return;
  const generation = ++workloadEnrollmentGeneration;
  const result = await api(context, workloadEnrollmentPath);
  if (session !== context || generation !== workloadEnrollmentGeneration) return;
  clearEnrollmentReview();
  let focusControl;
  list('enrollment-list', result.enrollments, 'No workload enrollment requests.', item => {
    const controls = element('div');
    controls.className = 'actions';
    if (item.state === 'pending' && result.enabled) {
      const review = button('Review enrollment', () => renderEnrollmentReview(item, review));
      controls.append(review);
    }
    if (item.state !== 'revoked') {
      const name = item.state === 'active' ? 'Revoke enrollment' : 'Reject request';
      controls.append(button(name, () => {
        if (window.confirm(`${name} for ${item.agent}? This certificate cannot be enrolled again.`)) {
          mutateWorkloadEnrollment(item, 'revoke');
        }
      }, 'danger'));
    }
    if (item.fingerprint === focusPin) focusControl = controls.querySelector('button');
    const rendered = row(item.agent, enrollmentStates[item.state], controls);
    const fingerprint = element('code', item.fingerprint);
    fingerprint.className = 'certificate-fingerprint';
    rendered.firstElementChild.append(fingerprint);
    return rendered;
  });
  if (focusPin) (focusControl ?? $('refresh-enrollments')).focus();
  $('enrollment-status').textContent = result.enabled ? '' : 'Workload enrollment is disabled in the TLS configuration.';
}

async function mutateWorkloadEnrollment(item, action, verifiedFingerprint) {
  const context = session;
  if (context?.role !== 'owner' || changingEnrollment) return;
  changingEnrollment = true;
  const submit = $('enrollment-review').querySelector('button[type=submit]');
  submit.disabled = true;
  const status = $('enrollment-status');
  try {
    const result = await api(context, `${workloadEnrollmentPath}/${encodeURIComponent(item.fingerprint)}/${action}`, sendJson('POST', {
      revision: item.revision, verified_fingerprint: verifiedFingerprint
    }));
    if (session !== context) return;
    clearEnrollmentReview();
    const message = `Enrollment ${action === 'approve' ? 'approved' : 'revoked'} for ${result.agent}.`;
    try {
      await loadWorkloadEnrollments(context, item.fingerprint);
      if (session === context) status.textContent = message;
    } catch (error) {
      if (session === context) status.textContent = `${message} Refresh the requests to see the updated state.`;
    }
  } catch (error) {
    if (session !== context) return;
    if (error.status === 409) {
      try { await loadWorkloadEnrollments(context, item.fingerprint); } catch { clearEnrollmentReview(); }
    }
    if (session === context) status.textContent = error.status === 409
      ? 'Enrollment changed. Review the current request before retrying.'
      : error.message;
  } finally {
    if (session === context) {
      changingEnrollment = false;
      submit.disabled = false;
    }
  }
}

$('enrollment-review').addEventListener('submit', event => {
  event.preventDefault();
  if (!currentEnrollmentReview) return;
  const verified = $('enrollment-verified').value.trim().toLowerCase();
  if (verified !== currentEnrollmentReview.fingerprint) {
    $('enrollment-status').textContent = 'The independently verified fingerprint does not match this request.';
    $('enrollment-verified').focus();
    return;
  }
  mutateWorkloadEnrollment(currentEnrollmentReview, 'approve', verified);
});
$('close-enrollment-review').addEventListener('click', () => clearEnrollmentReview(true));
$('refresh-enrollments').addEventListener('click', async () => {
  const context = session;
  try { await loadWorkloadEnrollments(context); }
  catch (error) {
    if (session === context) $('enrollment-status').textContent = error.message;
  }
});
