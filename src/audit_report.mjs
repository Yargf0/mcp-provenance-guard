import { inspectAuditLog, redactMetadata } from './audit_log.mjs';

const untrustedRules = new Set([
  'PROVENANCE_REQUIRES_CONFIRMATION', 'TAINT_UNVERIFIED', 'TAINT_UNAVAILABLE', 'MISSING_ORIGINS',
]);
const invalidConfirmationRules = new Set(['CONFIRMATION_REPLAY', 'CONFIRMATION_INVALID', 'CONFIRMATION_DENIED']);
const columns = [
  ['seq', 'Seq'], ['timestampIso', 'Timestamp (UTC)'], ['principal', 'Principal'], ['session', 'Session'],
  ['tool', 'Tool'], ['callId', 'Call ID'], ['decision', 'Decision'], ['rule', 'Rule'], ['origins', 'Origins'],
  ['taint', 'Taint'], ['approvalId', 'Approval ID'], ['argsHash', 'Arguments hash'], ['entryHash', 'Entry hash'],
];

function timestampIso(timestamp) {
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

function reportRow(entry) {
  const { seq, timestamp, principal, session, tool, callId, decision, rule, origins, taint, approvalId, argsHash, entryHash } = entry;
  const safeOrigins = origins && typeof origins === 'object'
    ? Object.fromEntries(Object.entries(origins).map(([k, v]) => [
      String(redactMetadata(k)), String(redactMetadata(v)),
    ]))
    : origins;
  const safeTaint = taint && typeof taint === 'object'
    ? { available: Boolean(taint.available), status: taint.status === null ? null : redactMetadata(taint.status) }
    : taint;
  return {
    seq, timestamp, timestampIso: timestampIso(timestamp),
    principal: redactMetadata(principal), session: redactMetadata(session),
    tool: redactMetadata(tool, true), callId: redactMetadata(callId),
    decision, rule: redactMetadata(rule), origins: safeOrigins, taint: safeTaint,
    approvalId: redactMetadata(approvalId), argsHash, entryHash,
  };
}

/** Build a report from schema-checked entries in a single audit snapshot. */
export function buildAuditReport(filePath, { checkpointPath, requireCheckpoint = false, allowTampered = false } = {}) {
  const { result, entries } = inspectAuditLog(filePath, { checkpointPath, requireCheckpoint, allowTampered });
  const { ok, status, code, message, count, firstSeq, lastSeq, headHash, checkpoint, errorLine = null } = result;
  const integrity = {
    ok, status, code, message, count, firstSeq, lastSeq, headHash,
    checkpoint: checkpoint && { count: checkpoint.count, headHash: checkpoint.headHash },
    errorLine,
  };
  if (!integrity.ok && (!allowTampered || integrity.status === 'error')) return { ok: false, integrity };

  const events = entries.map(reportRow);
  const incidents = [];
  const decisions = { allow: 0, ask: 0, deny: 0 };
  const byRule = new Map();
  const byTool = new Map();
  let blockedByUntrustedOrigin = 0;
  let manualConfirmations = 0;
  let replayOrInvalidConfirmations = 0;
  let earliest = Infinity;
  let latest = -Infinity;

  for (const event of events) {
    const { timestamp, decision, rule, tool, approvalId } = event;
    const blocked = decision === 'ask' || decision === 'deny';
    const manual = rule === 'CONFIRMATION_VALID' || (decision === 'allow' && Boolean(approvalId?.trim()));
    decisions[decision]++;
    if (blocked && untrustedRules.has(rule)) blockedByUntrustedOrigin++;
    if (manual) manualConfirmations++;
    if (invalidConfirmationRules.has(rule)) replayOrInvalidConfirmations++;
    if (blocked || manual) incidents.push(event);
    byRule.set(rule, (byRule.get(rule) ?? 0) + 1);
    byTool.set(tool, (byTool.get(tool) ?? 0) + 1);
    earliest = Math.min(earliest, timestamp);
    latest = Math.max(latest, timestamp);
  }

  return {
    ok: true, version: 1, generatedAt: new Date().toISOString(), integrity,
    summary: {
      totalCalls: events.length, decisions, blockedByUntrustedOrigin, manualConfirmations, replayOrInvalidConfirmations,
      byRule: Object.fromEntries(byRule), byTool: Object.fromEntries(byTool),
      timeRange: { startIso: timestampIso(earliest), endIso: timestampIso(latest) },
    },
    incidents, events,
  };
}

const htmlEntities = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
const escapeHtml = value => String(value ?? '').replace(/[&<>"'`]/g, character => htmlEntities[character]);
const cellText = value => value !== null && typeof value === 'object' ? JSON.stringify(value) : String(value ?? '');

function htmlTable(headers, rows, emptyMessage) {
  const head = headers.map(label => `<th scope="col">${escapeHtml(label)}</th>`).join('');
  const body = rows.map(row => `<tr>${row.map(value => `<td>${escapeHtml(cellText(value))}</td>`).join('')}</tr>`).join('\n');
  const emptyRow = `<tr><td colspan="${headers.length}">${escapeHtml(emptyMessage)}</td></tr>`;
  return `<div class="table-wrap"><table><thead><tr>${head}</tr></thead><tbody>${body || emptyRow}</tbody></table></div>`;
}

export function renderAuditHtml(report) {
  const { integrity, summary, incidents, events } = report;
  const { decisions, timeRange } = summary;
  const checkpoint = integrity.checkpoint
    ? `${escapeHtml(integrity.checkpoint.count)} entries · <code>${escapeHtml(integrity.checkpoint.headHash)}</code>`
    : 'Unavailable';
  const cards = [
    ['Total Calls', summary.totalCalls], ['Allowed', decisions.allow],
    ['Blocked / Confirmation Required', decisions.ask + decisions.deny, `${decisions.ask} ask · ${decisions.deny} deny`],
    ['Blocked by Untrusted Origin', summary.blockedByUntrustedOrigin],
    ['Manual Approvals', summary.manualConfirmations], ['Replays / Invalid / Denied', summary.replayOrInvalidConfirmations],
  ];
  const renderEvents = (rows, message) => htmlTable(
    columns.map(([, label]) => label), rows.map(event => columns.map(([key]) => event[key])), message,
  );
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Audit Security Report</title>
<style>
body { margin: 0; background: #f3f5f8; color: #172338; font: 1rem/1.5 system-ui, sans-serif; }
main { max-width: 90rem; margin: auto; padding: clamp(1rem, 3vw, 3rem); }
h1, h2, h3 { line-height: 1.2; margin: 0 0 .75rem; }
header p, .card p { margin: 0; color: #465672; }
section { margin-top: 2rem; }
.integrity, .card, .table-wrap { background: white; border: 1px solid #d5dce7; border-radius: .5rem; }
.integrity { padding: 1rem; border-inline-start: .4rem solid #177751; }
.integrity.failed { background: #fff3ef; border-inline-start-color: #b31f30; }
.integrity p { margin: .4rem 0 0; overflow-wrap: anywhere; }
.cards, .breakdown { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 13rem), 1fr)); gap: .75rem; }
.card { padding: 1rem; }
.card strong { display: block; font-size: 1.65rem; }
.table-wrap { overflow: auto; }
table { width: 100%; border-collapse: collapse; text-align: left; }
th, td { padding: .6rem .75rem; border-bottom: 1px solid #e1e6ef; vertical-align: top; overflow-wrap: anywhere; }
th { background: #eaf0f8; min-width: 4rem; }
tbody tr:last-child td { border-bottom: 0; }
.events table { min-width: 92rem; }
</style>
</head>
<body>
<main>
<header>
<h1>Audit Security Report</h1>
<p>Generated ${escapeHtml(report.generatedAt)}</p>
</header>
<section class="integrity${integrity.ok ? '' : ' failed'}" aria-labelledby="integrity">
<h2 id="integrity">Integrity Verification · ${integrity.ok ? 'VERIFIED' : 'TAMPERED / UNVERIFIED'}</h2>
<p><strong>${escapeHtml(integrity.code)}</strong> · ${escapeHtml(integrity.message)}${integrity.errorLine === null
    ? '' : ` (line ${escapeHtml(integrity.errorLine)})`}</p>
<p>Head hash <code>${escapeHtml(integrity.headHash)}</code></p>
<p>Checkpoint · ${checkpoint}</p>
${integrity.ok ? '' : '<p>Tables include only the verified chain prefix. The log as a whole failed verification.</p>'}
</section>
<section>
<h2>Summary</h2>
<div class="cards">
${cards.map(([label, count, detail]) => `<div class="card"><p>${escapeHtml(label)}</p><strong>${escapeHtml(count)}</strong>${
    detail ? `<p>${escapeHtml(detail)}</p>` : ''}</div>`).join('\n')}
</div>
<p>Time range (UTC) · ${escapeHtml(timeRange.startIso ?? 'Unavailable')} to ${escapeHtml(timeRange.endIso ?? 'Unavailable')}</p>
</section>
<section>
<h2>Breakdown</h2>
<div class="breakdown">
<div><h3>By Rule</h3>${htmlTable(['Rule', 'Count'], Object.entries(summary.byRule), 'No rules recorded.')}</div>
<div><h3>By Tool</h3>${htmlTable(['Tool', 'Count'], Object.entries(summary.byTool), 'No tools recorded.')}</div>
</div>
</section>
<section class="events"><h2>Incidents</h2>${renderEvents(incidents, 'No incidents recorded.')}</section>
<section class="events"><h2>Events</h2>${renderEvents(events, 'No events recorded.')}</section>
</main>
</body>
</html>
`;
}

function csvCell(value) {
  let text = cellText(value);
  if (/^\s*[=+\-@\t\r]/.test(text)) text = "'" + text;
  return /[",\r\n]/.test(text) ? '"' + text.replaceAll('"', '""') + '"' : text;
}

export function renderAuditCsv(report) {
  const header = columns.map(([key]) => key).join(',');
  const rows = report.events.map(event => columns.map(([key]) => csvCell(event[key])).join(','));
  return [header, ...rows, ''].join('\r\n');
}

export function renderAuditJson(report) {
  return JSON.stringify(report, null, 2) + '\n';
}

const renderers = { html: renderAuditHtml, csv: renderAuditCsv, json: renderAuditJson };

/** Return the report and its rendered output, if verification permits rendering. */
export function generateAuditReport(filePath, { format = 'html', ...options } = {}) {
  if (!Object.hasOwn(renderers, format)) {
    throw Object.assign(new TypeError('Expected an audit report format of html, json, or csv.'), {
      code: 'INVALID_ARGUMENTS',
    });
  }
  const report = buildAuditReport(filePath, options);
  return { report, output: report.ok ? renderers[format](report) : null };
}
