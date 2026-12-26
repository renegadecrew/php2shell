const form = document.querySelector('#lookup-form');
const input = document.querySelector('#domain');
const activeCheckInput = document.querySelector('#active-check');
const stopOnCandidateInput = document.querySelector('#stop-on-candidate');
const allBatchesInput = document.querySelector('#all-batches');
const button = document.querySelector('#submit');
const cancelButton = document.querySelector('#cancel-scan');
const notice = document.querySelector('#notice');
const results = document.querySelector('#results');
const progressPanel = document.querySelector('#scan-progress');
const progressLabel = document.querySelector('#progress-label');
const progressCount = document.querySelector('#progress-count');
const progressBar = document.querySelector('#progress-bar');
const footerSources = document.querySelector('#footer-sources');
const checksFilterInput = document.querySelector('#checks-filter');
const filterPills = [...document.querySelectorAll('.filter-pill')];

let currentData = null;
let activeScanId = null;
let activeEventSource = null;
let activeFilterMode = 'all';
let inventoryVisible = 50;
const inventoryFilterInput = document.querySelector('#inventory-filter');
const inventoryMoreButton = document.querySelector('#inventory-more');

function escapeText(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
}

function showNotice(message, error = false) {
  notice.hidden = false;
  notice.classList.toggle('error', error);
  notice.textContent = message;
}

function updateProgressUi(state) {
  const checked = state.checked || 0;
  const total = state.total || 0;
  progressBar.max = Math.max(total, 1);
  progressBar.value = Math.min(checked, progressBar.max);
  progressCount.textContent = total ? `${checked}/${total}` : '';
  if (state.phase === 'enumerating') progressLabel.textContent = 'Querying CT sources…';
  else if (state.phase === 'discovered') progressLabel.textContent = `${state.discovered} hosts found; preparing warning + verification…`;
  else if (state.phase === 'checking') {
    const host = state.hostname ? ` · ${state.hostname}` : '';
    const phase = state.hostPhase === 'verification'
      ? 'Verification'
      : state.hostPhase === 'verified'
        ? 'Verified'
        : state.hostPhase === 'checked'
          ? 'Not verified · next host'
          : 'Warning';
    progressLabel.textContent = `${phase}${host} · Batch ${state.batch}/${state.batches} · ${state.batchCompleted || 0}/${state.batchTotal || 0}`;
  }
  else if (state.phase === 'complete') progressLabel.textContent = `Complete · ${state.checked || 0} hosts checked`;
  else if (state.phase === 'cancelled') progressLabel.textContent = `Cancelled · ${state.checked || 0} hosts checked`;
  else if (state.phase === 'failed') progressLabel.textContent = 'Scan failed.';
}

function downloadReport(name, mimeType, content) {
  const blob = new Blob([content], { type: mimeType });
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

function csvCell(value) {
  let text = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

function exportCsv(data) {
  const entries = data.checks?.length ? data.checks : data.findings;
  const header = ['hostname', 'http_status', 'protocol', 'tls_error', 'php_detected', 'php_version', 'version_source', 'assessment', 'php2shell_fix_marker', 'http_evidence', 'version_evidence', 'sources', 'first_seen'];
  const lines = [header.map(csvCell).join(',')];
  for (const item of entries) {
    const check = item.check || {};
    lines.push([
      item.hostname,
      check.status ?? check.error,
      check.protocol,
      check.tlsError || '',
      check.phpPresent,
      check.phpVersion,
      check.phpVersionSource,
      check.assessment,
      check.php2ShellFix,
      (check.evidence || []).map((entry) => `${String(entry.protocol || '').toUpperCase()} ${entry.status ?? 'No response'} GET ${entry.path}${entry.location ? ` -> ${entry.location}` : ''}`).join('; '),
      check.versionEvidence ? `${String(check.versionEvidence.protocol || '').toUpperCase()} ${check.versionEvidence.status ?? 'No response'} GET ${check.versionEvidence.path} · ${check.versionEvidence.source || ''}` : '',
      (item.sources || []).join('; '),
      item.firstSeen
    ].map(csvCell).join(','));
  }
  const safeDomain = String(data.domain).replace(/[^a-z0-9.-]/gi, '_');
  downloadReport(`php2shell-${safeDomain}.csv`, 'text/csv;charset=utf-8', `\uFEFF${lines.join('\r\n')}`);
}

document.querySelector('#download-json').addEventListener('click', () => {
  if (!currentData) return;
  const safeDomain = String(currentData.domain).replace(/[^a-z0-9.-]/gi, '_');
  downloadReport(`php2shell-${safeDomain}.json`, 'application/json;charset=utf-8', JSON.stringify(currentData, null, 2));
});

document.querySelector('#download-csv').addEventListener('click', () => {
  if (currentData) exportCsv(currentData);
});

function syncActiveCheckUi() {
  if (!activeCheckInput) return;
  if (stopOnCandidateInput) stopOnCandidateInput.disabled = !activeCheckInput.checked;
  if (allBatchesInput) allBatchesInput.disabled = !activeCheckInput.checked;
  if (!activeCheckInput.checked) {
    showNotice('Active checks are off. The next scan will only list discovered hosts and will not contact them.');
  } else if (notice.textContent.startsWith('Active checks are off.')) {
    notice.hidden = true;
  }
}

if (activeCheckInput && stopOnCandidateInput) {
  activeCheckInput.addEventListener('change', syncActiveCheckUi);
  syncActiveCheckUi();
}

if (cancelButton) {
  cancelButton.addEventListener('click', async () => {
    if (!activeScanId) return;
    cancelButton.disabled = true;
    try {
      await fetch(`/api/scans/${encodeURIComponent(activeScanId)}/cancel`, { method: 'POST' });
    } catch {
      // Ignore transient cancel request errors; SSE close handles UI cleanup.
    }
  });
}

function matchesCheckFilter(item) {
  const check = item.check || {};
  if (activeFilterMode === 'candidates' && check.verifiedCandidate !== true) return false;
  if (activeFilterMode === 'warnings' && check.warning !== true) return false;
  if (activeFilterMode === 'php' && !check.phpPresent) return false;
  if (activeFilterMode === '200' && check.status !== 200) return false;
  if (activeFilterMode === '403' && check.status !== 403) return false;
  if (activeFilterMode === 'errors' && Number.isInteger(check.status)) return false;

  const query = (checksFilterInput?.value || '').trim().toLowerCase();
  if (!query) return true;
  const haystack = [
    item.hostname,
    check.status,
    check.error,
    check.tlsError,
    check.phpVersion,
    check.assessment
  ].filter(Boolean).join(' ').toLowerCase();
  return haystack.includes(query);
}

function renderChecksRows(data) {
  const checksBody = document.querySelector('#checks-rows');
  checksBody.replaceChildren();
  const filtered = (data.checks || []).filter(matchesCheckFilter);
  for (const item of filtered) {
    const check = item.check || {};
    const row = document.createElement('tr');
    const status = Number.isInteger(check.status) ? `${String(check.protocol || 'http').toUpperCase()} ${check.status}` : check.error || 'No response';
    const php = check.phpVersion || (check.phpPresent ? 'PHP, version hidden' : '—');
    const protocol = check.protocol === 'http' ? 'http' : 'https';
    const result = check.verifiedCandidate
      ? 'Verified candidate'
      : check.warning
        ? (check.verificationReason || 'Warning not verified')
        : (check.assessment || 'Not checked');
    row.innerHTML = `<td><a class="host-link" href="${protocol}://${escapeText(item.hostname)}/" target="_blank" rel="noopener noreferrer">${escapeText(item.hostname)} ↗</a></td><td>${escapeText(status)}</td><td>${escapeText(php)}</td><td>${escapeText(result)}</td>`;
    checksBody.append(row);
  }
  if (!filtered.length) {
    const emptyRow = document.createElement('tr');
    emptyRow.innerHTML = '<td colspan="4" class="empty">No probe evidence rows match the current filter.</td>';
    checksBody.append(emptyRow);
  }
}

if (checksFilterInput) {
  checksFilterInput.addEventListener('input', () => {
    if (currentData) renderChecksRows(currentData);
  });
}

if (inventoryFilterInput) {
  inventoryFilterInput.addEventListener('input', () => {
    inventoryVisible = 50;
    if (currentData) render(currentData, { streaming: false });
  });
}

if (inventoryMoreButton) {
  inventoryMoreButton.addEventListener('click', () => {
    inventoryVisible += 50;
    if (currentData) render(currentData, { streaming: false });
  });
}

for (const pill of filterPills) {
  pill.addEventListener('click', () => {
    activeFilterMode = pill.dataset.filter || 'all';
    for (const other of filterPills) other.classList.toggle('is-active', other === pill);
    if (currentData) renderChecksRows(currentData);
  });
}

function render(data, { streaming = false } = {}) {
  currentData = data;
  const suffixSearch = data.scopeType === 'publicSuffix';
  const activeScan = data.activeCheck === true;
  if (footerSources) footerSources.textContent = suffixSearch ? 'Shodan CTL + crt.sh' : 'Shodan CTL + crt.name';
  document.querySelector('#result-eyebrow').textContent = !activeScan ? 'DISCOVERED HOSTS' : 'SCAN RESULT';
  document.querySelector('#result-domain').textContent = data.domain;
  const stats = data.stats || {};
  const warnings = (data.checks || []).filter((item) => item.check?.warning === true && item.check?.verifiedCandidate !== true);
  document.querySelector('#result-count').textContent = !activeScan
    ? (suffixSearch ? `SAMPLE ${data.findings.length}/${data.stats.discoveredHostnames}` : `${data.findings.length} HOST${data.findings.length === 1 ? '' : 'S'}`)
    : `${data.findings.length} CONFIRMED · ${warnings.length} POTENTIAL`;
  document.querySelector('#result-summary').textContent = !activeScan
    ? `${stats.discoveredHostnames ?? data.findings.length} hosts found. No hosts were contacted.`
    : `Checked ${stats.checkedHosts ?? 0} of ${stats.discoveredHostnames ?? 0} hosts. Confirmed candidates: ${data.findings.length}. Potentially vulnerable: ${warnings.length}. A version banner alone is not confirmed.`;
  const targetPanel = document.querySelector('#target-assessment');
  const target = data.targetAssessment;
  targetPanel.hidden = !target;
  if (target) {
    document.querySelector('#target-host').textContent = target.hostname;
    const verdict = document.querySelector('#target-verdict');
    verdict.textContent = target.label;
    verdict.dataset.state = target.verdict;
    document.querySelector('#target-note').textContent = target.verdict === 'verified_exposed'
      ? 'phpinfo confirmed the affected version and the fix marker is absent.'
      : target.verdict === 'confirmed_patched'
        ? 'The fix marker is present. This host is not a candidate.'
        : target.verdict === 'warning_unverified'
          ? (target.evidence || 'The warning did not pass verification.')
          : target.verdict === 'fixed_release'
            ? 'The disclosed version is at or above the fixed release.'
            : target.message || 'Not enough evidence to raise a warning.';
  }
  const warningPanel = document.querySelector('#warning-panel');
  const warningRows = document.querySelector('#warning-rows');
  warningPanel.hidden = !activeScan || warnings.length === 0;
  warningRows.replaceChildren();
  for (const item of warnings) {
    const check = item.check || {};
    const card = document.createElement('article');
    card.className = 'warning-card';
    const protocol = check.protocol === 'http' ? 'http' : 'https';
    card.innerHTML = `<a class="host-link" href="${protocol}://${escapeText(item.hostname)}/" target="_blank" rel="noopener noreferrer">${escapeText(item.hostname)} ↗</a><p>PHP ${escapeText(check.warningVersion || check.phpVersion || 'unknown')} · Potentially vulnerable. ${escapeText(check.verificationReason || 'phpinfo did not confirm the missing fix marker.')} Verify on the host with php -i.</p>`;
    warningRows.append(card);
  }
  const body = document.querySelector('#rows');
  body.replaceChildren();
  const inventoryQuery = (inventoryFilterInput?.value || '').trim().toLowerCase();
  const visibleFindings = data.findings.filter((finding) => !inventoryQuery || String(finding.hostname).toLowerCase().includes(inventoryQuery));
  const page = visibleFindings.slice(0, inventoryVisible);
  for (const finding of page) {
    const row = document.createElement('tr');
    const check = finding.check;
    const status = check ? (check.status ? String(check.status) : escapeText(check.error || 'No response')) : '<span class="passive">NOT CHECKED</span>';
    const versionEvidence = check?.versionEvidence;
    const versionDetails = versionEvidence
      ? ` · GET ${versionEvidence.path} · ${versionEvidence.source || 'PHP version'}`
      : check?.phpVersionSource ? ` · ${check.phpVersionSource}` : '';
    const php = check ? `${escapeText(check.phpVersion || '—')}<small>${escapeText(check.assessment || '')}${escapeText(versionDetails)}</small>` : '—';
    const protocol = check?.protocol === 'http' ? 'http' : 'https';
    row.innerHTML = `<td><a class="host-link" href="${protocol}://${escapeText(finding.hostname)}/" target="_blank" rel="noopener noreferrer">${escapeText(finding.hostname)} ↗</a></td><td>${finding.sources.map((source) => `<span class="source-tag">${escapeText(source)}</span>`).join('')}</td><td>${escapeText(finding.firstSeen || '—')}</td><td>${status}</td><td>${php}</td>`;
    body.append(row);
  }
  const showInventory = !activeScan || data.findings.length > 0;
  document.querySelector('#inventory-toolbar').hidden = !showInventory || data.findings.length < 8;
  document.querySelector('#results-table').hidden = !showInventory;
  if (activeScan && data.findings.length === 0) {
    document.querySelector('#results-table').hidden = true;
    document.querySelector('#inventory-toolbar').hidden = true;
  }
  const inventoryCount = document.querySelector('#inventory-count');
  if (inventoryCount) inventoryCount.textContent = `${page.length}/${visibleFindings.length} shown`;
  if (inventoryMoreButton) inventoryMoreButton.hidden = !showInventory || page.length >= visibleFindings.length;
  document.querySelector('#empty').hidden = visibleFindings.length > 0;
  document.querySelector('#empty').textContent = activeScan
    ? (streaming ? 'No verified candidates yet.' : 'No verified candidates.')
    : suffixSearch
      ? (data.errors.length ? 'CT source unavailable; no hosts returned.' : 'No hosts returned for this suffix.')
      : 'No hosts discovered.';
  const checksPanel = document.querySelector('#checks-panel');
  checksPanel.hidden = !activeScan || data.checks.length === 0;
  if (activeScan && data.checks.length) checksPanel.open = warnings.length > 0 && data.findings.length === 0;
  document.querySelector('#checks-summary').textContent = `Host details (${data.checks.length})`;
  renderChecksRows(data);

  const errorBox = document.querySelector('#source-errors');
  errorBox.hidden = data.errors.length === 0;
  errorBox.textContent = data.errors.length === 1
    ? `${data.errors[0].source} was unavailable.`
    : 'Some discovery sources were unavailable.';
  document.querySelector('#queried-at').textContent = `${new Date(data.queriedAt).toLocaleString('en-GB')}${data.cancelled ? ' · cancelled' : ''}`;
  results.hidden = false;
}

function finishScanUi() {
  if (activeEventSource) {
    activeEventSource.close();
    activeEventSource = null;
  }
  activeScanId = null;
  progressPanel.hidden = true;
  button.disabled = false;
  button.querySelector('span:first-child').textContent = 'Scan';
  if (cancelButton) cancelButton.disabled = false;
}

function showSourceNotices() {
  notice.hidden = true;
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (activeEventSource) activeEventSource.close();
  const activeCheck = activeCheckInput ? activeCheckInput.checked : true;
  const stopOnCandidate = stopOnCandidateInput ? stopOnCandidateInput.checked : true;

  results.hidden = true;
  notice.hidden = true;
  inventoryVisible = 50;
  if (inventoryFilterInput) inventoryFilterInput.value = '';
  progressPanel.hidden = false;
  progressLabel.textContent = activeCheck ? 'Starting scan…' : 'Querying CT sources…';
  progressCount.textContent = '';
  progressBar.max = 90;
  progressBar.value = 0;
  button.disabled = true;
  button.querySelector('span:first-child').textContent = 'Scanning…';
  if (cancelButton) cancelButton.disabled = false;

  try {
    const startResponse = await fetch('/api/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        domain: input.value,
        activeCheck,
        stopOnCandidate,
        maxBatches: allBatchesInput?.checked ? null : 3
      })
    });
    const startData = await startResponse.json();
    if (!startResponse.ok) {
      throw new Error(startData.error || 'Request failed.');
    }

    activeScanId = startData.scanId;
    const events = new EventSource(`/api/scans/${encodeURIComponent(activeScanId)}/events`);
    activeEventSource = events;

    events.addEventListener('progress', (ev) => {
      updateProgressUi(JSON.parse(ev.data));
    });
    events.addEventListener('batch', (ev) => {
      render(JSON.parse(ev.data), { streaming: true });
    });
    events.addEventListener('complete', (ev) => {
      const data = JSON.parse(ev.data);
      render(data, { streaming: false });
      showSourceNotices(data);
      finishScanUi();
    });
    events.addEventListener('cancelled', (ev) => {
      const data = JSON.parse(ev.data);
      if (data?.checks) {
        render(data, { streaming: false });
        showNotice(`Scan cancelled after ${data.stats?.checkedHosts ?? 0} hosts; partial results are shown below.`);
      } else {
        showNotice('Scan cancelled.');
      }
      finishScanUi();
    });
    events.addEventListener('scan-error', (ev) => {
      const payload = JSON.parse(ev.data);
      showNotice(payload.error || 'Scan failed.', true);
      finishScanUi();
    });
    events.onerror = async () => {
      if (!activeScanId) return;
      try {
        const res = await fetch(`/api/scans/${encodeURIComponent(activeScanId)}`);
        if (res.ok) {
          const snapshot = await res.json();
          if (snapshot.status === 'running') return; // Allow EventSource automatic reconnect.
          if (snapshot.report) render(snapshot.report, { streaming: false });
          if (snapshot.status === 'failed') showNotice(snapshot.error || 'Scan failed.', true);
        }
      } catch {
        showNotice('Connection error.', true);
      }
      finishScanUi();
    };
  } catch (error) {
    const raw = error?.message || 'Connection error.';
    showNotice(raw === 'Failed to fetch'
      ? 'Cannot reach the local PHP2Shell server. Start it with npm start and open http://127.0.0.1:3000.'
      : raw, true);
    finishScanUi();
  }
});
