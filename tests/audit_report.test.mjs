import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs, {
  existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { createAuditLog } from 'mcp-provenance-guard/audit-log';
import {
  buildAuditReport, generateAuditReport, renderAuditCsv, renderAuditHtml, renderAuditJson,
} from 'mcp-provenance-guard/audit-report';
import { runCli } from '../src/cli.mjs';

const record = {
  timestamp: 1000, principal: 'fixture-user', session: 'fixture-session', tool: 'send_report', callId: 'call-1',
  decision: 'allow', rule: 'ALLOW',
};

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'provenance-report-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'audit.jsonl');
}

function cli(args) {
  const result = spawnSync(process.execPath, ['src/cli.mjs', 'report-audit', ...args], {
    cwd: new URL('../', import.meta.url), encoding: 'utf8', timeout: 5000,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

function assertError(result, code) {
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stdout, '');
  const error = JSON.parse(result.stderr);
  assert.deepEqual(Object.keys(error).sort(), ['code', 'error']);
  assert.equal(error.code, code);
  assert.ok(error.error);
}

test('builds summary counts, integrity metadata, incidents, and sanitized rows', t => {
  const path = fixture(t);
  const log = createAuditLog(path);
  const cases = [
    ['allow', 'ALLOW'], ['ask', 'PROVENANCE_REQUIRES_CONFIRMATION'], ['deny', 'TAINT_UNVERIFIED'],
    ['deny', 'TAINT_UNAVAILABLE'], ['ask', 'MISSING_ORIGINS'], ['allow', 'CONFIRMATION_VALID', 'approved'],
    ['allow', 'ALLOW', 'also-approved'], ['deny', 'CONFIRMATION_REPLAY', 'replayed'],
    ['deny', 'CONFIRMATION_INVALID'], ['deny', 'CONFIRMATION_DENIED'], ['allow', 'TAINT_UNAVAILABLE'],
    ['ask', '__proto__', 'pending'],
  ];
  const rows = cases.map(([decision, rule, approvalId], seq) => log.append({
    ...record, timestamp: seq === 0 ? 5000 : 1000 + seq, callId: `call-${seq}`, decision, rule, approvalId,
    tool: seq === 0 ? 'constructor' : record.tool,
  }));
  const report = buildAuditReport(path, { requireCheckpoint: true });
  assert.equal(report.ok, true);
  assert.equal(report.version, 1);
  assert.equal(new Date(report.generatedAt).toISOString(), report.generatedAt);
  assert.deepEqual(report.integrity, {
    ok: true, status: 'verified', code: 'OK', message: 'Audit log verified.', count: 12, firstSeq: 0, lastSeq: 11,
    headHash: rows[11].entryHash, checkpoint: { count: 12, headHash: rows[11].entryHash }, errorLine: null,
  });
  assert.deepEqual(report.summary, {
    totalCalls: 12, decisions: { allow: 4, ask: 3, deny: 5 }, blockedByUntrustedOrigin: 4, manualConfirmations: 2,
    replayOrInvalidConfirmations: 3, byTool: { constructor: 1, send_report: 11 },
    byRule: { ALLOW: 2, PROVENANCE_REQUIRES_CONFIRMATION: 1, TAINT_UNVERIFIED: 1, TAINT_UNAVAILABLE: 2,
      MISSING_ORIGINS: 1, CONFIRMATION_VALID: 1, CONFIRMATION_REPLAY: 1, CONFIRMATION_INVALID: 1,
      CONFIRMATION_DENIED: 1, ['__proto__']: 1 },
    timeRange: { startIso: '1970-01-01T00:00:01.001Z', endIso: '1970-01-01T00:00:05.000Z' },
  });
  assert.deepEqual(report.incidents.map(row => row.seq), [1, 2, 3, 4, 5, 6, 7, 8, 9, 11]);
  assert.deepEqual(report.events, rows.map(({ version, prevHash, ...row }) => ({
    ...row, timestampIso: new Date(row.timestamp).toISOString(),
  })));
});

test('handles empty audits and timestamps outside the ISO date range', t => {
  const path = fixture(t);
  writeFileSync(path, '');
  let report = buildAuditReport(path);
  assert.deepEqual(report.events, []);
  assert.deepEqual(report.summary.timeRange, { startIso: null, endIso: null });
  assert.equal(renderAuditCsv(report).trimEnd().split('\r\n').length, 1);
  createAuditLog(path).append({ ...record, timestamp: Number.MAX_SAFE_INTEGER });
  report = buildAuditReport(path);
  assert.equal(report.events[0].timestampIso, null);
  assert.deepEqual(report.summary.timeRange, { startIso: null, endIso: null });
});

test('renders self-contained HTML and escapes hostile strings in metadata and breakdowns', t => {
  const path = fixture(t);
  const attribute = '"><img src=x onerror=alert(1)> \' & `';
  const log = createAuditLog(path);
  log.append({ ...record, principal: attribute, tool: attribute, callId: attribute, rule: attribute });
  const report = buildAuditReport(path);
  report.events[0].principal = '<script>alert(1)</script>';
  const html = renderAuditHtml(report);
  assert.match(html, /^<!doctype html>/);
  assert.match(html, /<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">/);
  assert.match(html, /Integrity Verification · VERIFIED/);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.equal(html.split('&quot;&gt;&lt;img src=x onerror=alert(1)&gt; &#39; &amp; &#96;').length - 1, 5);
  assert.doesNotMatch(html, /<script|<img|<link|https?:\/\//i);
  for (const section of ['Summary', 'By Rule', 'By Tool', 'Incidents', 'Events']) {
    assert.ok(html.includes('>' + section + '<'));
  }
});

test('renders RFC-4180 CSV and protects against spreadsheet formulas', () => {
  const event = {
    seq: 0, timestampIso: '1970-01-01T00:00:01.000Z', principal: '=cmd|payload', session: '+1', tool: '-1',
    callId: '  @SUM(1)', decision: '\t=1', rule: '\r=2', origins: { subject: 'web' },
    taint: { available: true, status: null }, approvalId: 'with "quotes", commas\r\nand a line break',
  };
  const csv = renderAuditCsv({ events: [event] });
  const header = 'seq,timestampIso,principal,session,tool,callId,decision,rule,origins,taint,approvalId,argsHash,entryHash';
  assert.equal(csv, header + '\r\n' +
    '0,1970-01-01T00:00:01.000Z,\'=cmd|payload,\'+1,\'-1,\'  @SUM(1),\'\t=1,"\'\r=2",' +
    '"{""subject"":""web""}","{""available"":true,""status"":null}","with ""quotes"", commas\r\nand a line break",,\r\n');
});

test('all renderers omit raw bodies, secrets, and filesystem paths', t => {
  const path = fixture(t);
  const checkpointPath = path + '.private-witness';
  const secret = 'fixture-auth-token';
  const body = 'private fixture report body';
  const artifact = 'C:\\private-workspace\\source-document.txt';
  createAuditLog(path, { checkpointPath }).append({
    ...record, session: dirname(path), approvalId: artifact,
    args: { secret, body, artifact }, origins: { artifact: { path: artifact, text: body } },
    taint: { available: true, status: 'verified', secret },
  });
  const report = buildAuditReport(path, { checkpointPath });
  for (const render of [renderAuditHtml, renderAuditJson, renderAuditCsv]) {
    const output = render(report);
    for (const raw of [secret, body, artifact, 'private-workspace', 'source-document.txt', path, '.private-witness',
      'provenance-report-', 'prevHash']) {
      assert.ok(!output.includes(raw), `Leaked ${raw}`);
    }
    assert.ok(output.includes('unverifiedArtifact'));
    assert.ok(output.includes(report.events[0].argsHash));
  }
  assert.equal(renderAuditJson(report), renderAuditJson(report));
  assert.deepEqual(JSON.parse(renderAuditJson(report)), report);
});

test('tampering fails closed by default and opt-in reports only the verified prefix', t => {
  const path = fixture(t);
  const log = createAuditLog(path);
  log.append(record);
  log.append({ ...record, callId: 'original-2' });
  log.append({ ...record, callId: 'original-3' });
  writeFileSync(path, readFileSync(path, 'utf8').replace('original-2', 'tampered-2'));
  const failed = buildAuditReport(path);
  assert.equal(failed.ok, false);
  assert.equal(failed.integrity.ok, false);
  assert.equal(failed.integrity.code, 'HASH_MISMATCH');
  assert.equal(failed.integrity.errorLine, 2);
  assert.equal(failed.events, undefined);
  assert.equal(generateAuditReport(path).output, null);
  const allowed = buildAuditReport(path, { allowTampered: true });
  assert.equal(allowed.ok, true);
  assert.deepEqual(allowed.integrity, failed.integrity);
  assert.deepEqual(allowed.events.map(event => event.callId), ['call-1']);
  const out = path + '.html';
  let result = cli([path, '--out', out]);
  assert.equal(result.status, 2, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), failed.integrity);
  assert.equal(existsSync(out), false);
  writeFileSync(out, 'prior report');
  result = cli([path, '--out', out]);
  assert.equal(result.status, 2, result.stderr);
  assert.equal(readFileSync(out, 'utf8'), 'prior report');
  result = cli([path, '--allow-tampered', '--out', out]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, '');
  assert.match(readFileSync(out, 'utf8'), /TAMPERED \/ UNVERIFIED/);
  result = cli([path, '--allow-tampered', '--format', 'csv']);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stderr).integrity.code, 'HASH_MISMATCH');
  assert.match(result.stdout, /^seq,timestampIso,/);
});

test('CLI reports in all formats and verifies required custom checkpoints', t => {
  const path = fixture(t);
  const checkpointPath = path + '.witness';
  const entry = createAuditLog(path, { checkpointPath }).append(record);
  const args = [path, '--checkpoint', checkpointPath, '--require-checkpoint'];
  for (const [options, match] of [
    [[], /^<!doctype html>/], [['--format', 'html'], /^<!doctype html>/], [['--format', 'csv'], /^seq,timestampIso,/],
  ]) {
    const result = cli([...args, ...options]);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');
    assert.match(result.stdout, match);
    assert.ok(result.stdout.includes(entry.entryHash));
  }
  const result = cli([...args, '--format=json']);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.deepEqual(report.integrity.checkpoint, { count: 1, headHash: entry.entryHash });
  const missing = cli([path, '--require-checkpoint']);
  assert.equal(missing.status, 2, missing.stderr);
  assert.equal(JSON.parse(missing.stdout).code, 'CHECKPOINT_MISSING');
  const allowed = cli([path, '--require-checkpoint', '--allow-tampered', '--format', 'json']);
  assert.equal(allowed.status, 0, allowed.stderr);
  assert.equal(JSON.parse(allowed.stdout).integrity.ok, false);
  assert.equal(JSON.parse(allowed.stdout).summary.totalCalls, 1);
});

test('CLI writes a report atomically and reports write errors without leaving a staging file', t => {
  const path = fixture(t);
  createAuditLog(path).append(record);
  const out = path + '.json';
  const result = cli([path, '--out', out, '--format', 'json']);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, '');
  assert.equal(JSON.parse(readFileSync(out, 'utf8')).summary.totalCalls, 1);
  for (const protectedPath of [path, path + '.checkpoint.json', path + '.lock']) {
    assertError(cli([path, '--out', protectedPath]), 'INVALID_PATH');
  }
  const directory = join(dirname(path), 'directory');
  mkdirSync(directory);
  const before = readdirSync(dirname(path));
  assertError(cli([path, '--out', directory]), 'WRITE_ERROR');
  assertError(cli([path, '--out', join(directory, 'missing-parent', 'report.html')]), 'WRITE_ERROR');
  assert.deepEqual(readdirSync(dirname(path)), before);
});

test('CLI help documents options and CLI errors reject invalid arguments, unreadable files, and UNC paths', t => {
  const path = fixture(t);
  for (const flag of ['--help', '-h']) {
    const result = cli([flag]);
    assert.equal(result.status, 0, result.stderr);
    for (const option of ['--format', '--out', '--checkpoint', '--require-checkpoint', '--allow-tampered']) {
      assert.ok(result.stdout.includes(option));
    }
    assert.match(result.stdout, /\n  0  report generated/);
    assert.match(result.stdout, /\n  2  audit integrity failure/);
    assert.match(result.stdout, /\n  1  invalid arguments/);
  }
  assert.equal(buildAuditReport(path, { allowTampered: true }).integrity.code, 'READ_ERROR');
  assertError(cli([path, '--allow-tampered']), 'READ_ERROR');
  createAuditLog(path).append(record);
  const checkpointDirectory = join(dirname(path), 'checkpoint-directory');
  mkdirSync(checkpointDirectory);
  assertError(cli([path, '--checkpoint', checkpointDirectory, '--allow-tampered']), 'READ_ERROR');
  for (const args of [[], [path, path], [path, '--format', 'xml'], [path, '--out'], [path, '--out='],
    [path, '--checkpoint='], [path, '--unknown'], [path, '--format=html', '--format=csv']]) {
    assertError(cli(args), 'INVALID_ARGUMENTS');
  }
  for (const network of ['//fixture.invalid/share/audit.jsonl', '\\\\?\\UNC\\fixture.invalid\\share\\audit.jsonl']) {
    const failure = buildAuditReport(network, { allowTampered: true });
    assert.equal(failure.ok, false);
    assert.equal(failure.integrity.code, 'INVALID_PATH');
    assertError(cli([network]), 'INVALID_PATH');
    assertError(cli([path, '--checkpoint', network]), 'INVALID_PATH');
    assertError(cli([path, '--out', network]), 'INVALID_PATH');
  }
});

test('rejects network symlink targets for the audit, checkpoint, and output before following them', async t => {
  const path = fixture(t);
  createAuditLog(path).append(record);
  const link = join(dirname(path), 'share-link');
  symlinkSync(dirname(path), link, process.platform === 'win32' ? 'junction' : 'dir');
  const readlinkSync = fs.readlinkSync;
  const mock = t.mock.method(fs, 'readlinkSync', target =>
    target === link ? '//fixture.invalid/share' : readlinkSync(target));
  syncBuiltinESMExports();
  try {
    for (const args of [
      [join(link, 'audit.jsonl')], [path, '--checkpoint', join(link, 'checkpoint.json')], [path, '--out', join(link, 'out.html')],
    ]) {
      const result = { stdout: '', stderr: '' };
      result.status = await runCli(['report-audit', ...args], {
        stdout: { write: output => { result.stdout += output; } },
        stderr: { write: output => { result.stderr += output; } },
      });
      assertError(result, 'INVALID_PATH');
    }
    assert.equal(mock.mock.callCount(), 3);
    assert.equal(existsSync(join(dirname(path), 'out.html')), false);
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
  }
});

test('neutralizes whitespace-prefixed CSV controls, secret tokens in metadata, and path-bearing flag errors', t => {
  const path = fixture(t);
  const bearer = 'Bearer synthetic-secret-token-value';
  const apiKey = 'sk-synthetic-token-12345678901234567890';
  const originKey = 'sk-origin-key-12345678901234567890';
  const originKind = 'ghp_1234567890123456789012';
  const taintSecret = 'sk-taint-status-12345678901234567890';
  createAuditLog(path).append({
    ...record, callId: apiKey, approvalId: bearer,
    origins: { [originKey]: { kind: originKind } },
    taint: { available: true, status: taintSecret },
  });
  const report = buildAuditReport(path);
  for (const render of [renderAuditHtml, renderAuditJson, renderAuditCsv]) {
    const output = render(report);
    for (const secret of [bearer, apiKey, originKey, originKind, taintSecret]) {
      assert.ok(!output.includes(secret), `Leaked ${secret}`);
    }
  }
  const csv = renderAuditCsv({
    events: [
      { ...report.events[0], principal: ' \t=1', session: ' \r2' },
    ],
  });
  assert.ok(csv.includes("' \t=1"));
  assert.ok(csv.includes('"\' \r2"'));

  for (const badFlag of ['--C:\\private-workspace\\secret-flag', `--${apiKey}`]) {
    const flagResult = cli([path, badFlag]);
    assertError(flagResult, 'INVALID_ARGUMENTS');
    assert.ok(!flagResult.stderr.includes('private-workspace'));
    assert.ok(!flagResult.stderr.includes(apiKey));
  }
});
