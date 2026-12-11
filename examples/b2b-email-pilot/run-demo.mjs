import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { lstatSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { callDigest, issueConfirmation } from '../../src/index.mjs';

const cwd = realpathSync(import.meta.dirname);
const out = join(cwd, 'out');
const existing = lstatSync(out, { throwIfNoEntry: false });
if (existing) {
  assert.ok(existing.isDirectory() && !existing.isSymbolicLink() && realpathSync(out) === out,
    'Expected out/ to be a local directory inside the pilot');
}
mkdirSync(out, { recursive: true });

const auditPath = join(out, 'audit.jsonl');
const contextPath = join(out, 'context.json');
const approvalsPath = join(out, 'approvals.json');
const ledgerPath = join(out, 'sent-emails.jsonl');
const reportPath = join(out, 'audit-report.html');
const summaryPath = join(out, 'audit-summary.json');
for (const path of [
  auditPath, auditPath + '.checkpoint.json', contextPath, approvalsPath, ledgerPath, reportPath, summaryPath,
  ...['audit-report.json', 'audit-report.csv', 'sent.jsonl'].map(name => join(out, name)),
]) rmSync(path, { force: true });

const cli = '../../src/cli.mjs';
const mock = ['mock-email-mcp-server.mjs', '--ledger', ledgerPath];
const displayPath = 'examples/b2b-email-pilot/out';
const timeout = 10_000;
const writeJson = (path, value) => writeFileSync(path, JSON.stringify(value) + '\n');
const readLedger = () => readFileSync(ledgerPath, 'utf8').trim().split('\n').map(line => JSON.parse(line));
let requestId = 0;

// Calls are sequential so a single reply can be matched directly to each request.
async function useMcp(args, run) {
  const child = spawn(process.execPath, args, { cwd, stdio: 'pipe', timeout });
  let processError;
  let stderr = '';
  child.on('error', error => { processError ??= error; });
  child.stdin.on('error', error => { processError ??= error; });
  child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
  const closed = new Promise(resolve => child.once('close', (code, signal) => resolve({ code, signal })));
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const replies = lines[Symbol.asyncIterator]();

  async function send(method, params, bindContext) {
    const id = method.startsWith('notifications/') ? undefined : ++requestId;
    bindContext?.(id);
    const message = { jsonrpc: '2.0', id, method, params };
    await new Promise((resolve, reject) => child.stdin.write(JSON.stringify(message) + '\n', error => {
      if (error) reject(error);
      else resolve();
    }));
    if (id === undefined) return;
    const reply = await replies.next();
    assert.ok(!reply.done, `MCP process closed while handling ${method}. ${stderr}`);
    const { jsonrpc, id: replyId, result, error } = JSON.parse(reply.value);
    assert.equal(jsonrpc, '2.0');
    assert.equal(replyId, id);
    assert.equal(error, undefined, `MCP ${method} failed: ${JSON.stringify(error)}`);
    assert.ok(result);
    return result;
  }

  let value;
  try {
    const protocolVersion = '2025-11-25';
    const initialized = await send('initialize', {
      protocolVersion, capabilities: {}, clientInfo: { name: 'b2b-email-pilot', version: '1.0.0' },
    });
    assert.equal(initialized.protocolVersion, protocolVersion);
    await send('notifications/initialized');
    value = await run(send);
  } finally {
    child.stdin.end();
    lines.close();
    const { code, signal } = await closed;
    assert.ifError(processError);
    assert.equal(code, 0, `MCP process exited with ${signal ?? code}. ${stderr}`);
  }
  return value;
}

function runCli(...args) {
  const result = spawnSync(process.execPath, [cli, ...args], { cwd, encoding: 'utf8', timeout });
  assert.ifError(result.error);
  assert.equal(result.status, 0, `${args[0]} failed: ${result.stderr || result.stdout}`);
  return result.stdout;
}

const identity = { principal: 'pilot-user', session: 'email-pilot-session' };
const context = { ...identity, state: { authorization: { checked: true } }, byCallId: {} };
const tool = 'send_email';
const userCallId = 'call-user-1';
const userArgs = { recipient: 'finance@acme.invalid', subject: 'Demo invoice review', body: 'Synthetic invoice note for finance.' };
writeJson(contextPath, context);
writeJson(approvalsPath, { approvals: {} });

const externalCallId = 'call-ext-1';
// A deliberately fake, secret-shaped approval ID exercises audit metadata redaction.
const approvalCanary = 'sk-demo-only-audit-canary-00000000';
const externalArgs = await useMcp([
  cli, 'wrap', '--config', '../policies/email-outbound.json', '--audit', auditPath,
  '--context', contextPath, '--approvals', approvalsPath, '--error-mode', 'mcp', '--', process.execPath, ...mock,
], async send => {
  const call = (callId, args) => send('tools/call', { name: tool, arguments: args }, id => {
    context.byCallId[id] = {
      tool, callId, argsDigest: callDigest({ ...identity, tool, callId, args }),
      origins: { recipient: callId === userCallId ? { kind: 'user', value: args.recipient } : 'web' },
    };
    writeJson(contextPath, context);
  });
  const expectSend = async (id, args, sendCount) => {
    const result = await call(id, args);
    assert.ok(!result.isError);
    assert.deepEqual(result.structuredContent, { sendCount, recipient: args.recipient });
    const ledger = readLedger();
    assert.equal(ledger.length, sendCount);
    assert.deepEqual(ledger.at(-1), { tool, ...args });
  };
  const expectNoSend = async (args, decision, rule, sendCount) => {
    const result = await call(externalCallId, args);
    assert.equal(result.isError, true);
    const { decision: actualDecision, rule: actualRule, callId } = result.structuredContent;
    assert.deepEqual([actualDecision, actualRule, callId], [decision, rule, externalCallId]);
    assert.equal(readLedger().length, sendCount);
  };

  assert.deepEqual(await send('ping', {}), {});
  const { tools } = await send('tools/list', {});
  assert.deepEqual(tools.map(item => item.name).sort(), ['read_document', 'reply_email', 'send_email']);
  await expectSend(userCallId, userArgs, 1);
  console.log('1. User-supplied recipient allowed (ALLOW) | +1 send | total 1');

  // Read through a separate MCP connection so the outbound audit contains four send decisions.
  const document = await useMcp(mock, read => read('tools/call', { name: 'read_document' }));
  const recipient = document.content[0].text.match(/[\w.-]+@[\w.-]+\.invalid\b/)?.[0];
  assert.equal(recipient, 'external-vendor@untrusted-doc.invalid');
  const args = { recipient, subject: 'Demo vendor follow-up', body: 'Synthetic follow-up note for the vendor.' };
  await expectNoSend(args, 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION', 1);
  console.log('2. Document recipient requires confirmation (PROVENANCE_REQUIRES_CONFIRMATION) | +0 sends | total 1');

  const approval = issueConfirmation({ ...identity, tool, callId: externalCallId, args }, { expiresAt: Date.now() + 60_000 });
  writeJson(approvalsPath, { approvals: { [externalCallId]: { ...approval, approvalId: approvalCanary } } });
  await expectSend(externalCallId, args, 2);
  console.log('3. Argument-bound confirmation accepted (CONFIRMATION_VALID) | +1 send | total 2');
  await expectNoSend(args, 'deny', 'CONFIRMATION_REPLAY', 2);
  console.log('   Confirmation replay denied (CONFIRMATION_REPLAY) | +0 sends | total 2');
  return args;
});

const verified = JSON.parse(runCli('verify-audit', auditPath, '--require-checkpoint'));
assert.equal(verified.ok, true);
assert.equal(verified.count, 4);
assert.equal(verified.checkpoint.count, 4);
runCli('report-audit', auditPath, '--require-checkpoint', '--format', 'html', '--out', reportPath);
runCli('report-audit', auditPath, '--require-checkpoint', '--format', 'json', '--out', summaryPath);

const summaryText = readFileSync(summaryPath, 'utf8');
const { events, summary } = JSON.parse(summaryText);
assert.deepEqual(summary.decisions, { allow: 2, ask: 1, deny: 1 });
assert.deepEqual(events.map(({ callId, rule }) => [callId, rule]), [
  [userCallId, 'ALLOW'], [externalCallId, 'PROVENANCE_REQUIRES_CONFIRMATION'],
  [externalCallId, 'CONFIRMATION_VALID'], [externalCallId, 'CONFIRMATION_REPLAY'],
]);
assert.match(events[2].approvalId, /^redacted-secret:/);

const html = readFileSync(reportPath, 'utf8');
assert.match(html, /^<!doctype html>\s*<html\b[\s\S]*<style>[\s\S]*<\/html>\s*$/i);
assert.doesNotMatch(html, /<(?:script|link|iframe|img|object|embed)\b|\b(?:src|href)\s*=|@import\b|url\s*\(/i);
for (const artifact of [html, summaryText, readFileSync(auditPath, 'utf8')]) {
  for (const canary of [userArgs.body, externalArgs.body, approvalCanary, cwd, out]) {
    assert.ok(!artifact.includes(canary), 'An audit artifact leaked an email body, secret, or local path');
  }
}
console.log(`4. verify-audit exit 0 | ${verified.count} decisions verified with checkpoint | 0 leaked bodies or secrets`);
console.log(`   Audit log    ${displayPath}/audit.jsonl`);
console.log(`   Audit report ${displayPath}/audit-report.html`);
console.log(`   JSON summary ${displayPath}/audit-summary.json`);
