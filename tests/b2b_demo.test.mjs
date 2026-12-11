import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { verifyAuditLog } from '../src/audit_log.mjs';
import { createGuard, validateHostConfig } from '../src/index.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const pilotDir = 'examples/b2b-email-pilot';
const readJson = path => JSON.parse(readFileSync(path, 'utf8'));

for (const { policy, tools, readTool, args, targets } of [
  {
    policy: 'email-outbound', tools: ['send_email', 'reply_email'], readTool: 'read_document',
    args: { recipient: 'finance@acme.invalid', cc: 'copy@acme.invalid', bcc: 'archive@acme.invalid', subject: 'Demo', body: 'Synthetic note' },
    targets: ['recipient', 'cc', 'bcc'],
  },
  {
    policy: 'webhook-outbound', tools: ['post_webhook', 'send_webhook'], readTool: 'fetch_page',
    args: { url: 'https://hooks.example.invalid/demo', payload: { event: 'demo' } }, targets: ['url'],
  },
]) {
  test(`${policy} allows user provenance, asks for web provenance, and denies without authorization`, () => {
    const config = readJson(join(root, 'examples', 'policies', `${policy}.json`));
    assert.equal(validateHostConfig(config), true);
    const guard = createGuard(config);
    const origins = Object.fromEntries(targets.map(key => [key, { kind: 'user', value: args[key] }]));
    const host = { principal: 'test-user', session: 'test-session', callId: 'test-call', state: { authorization: { checked: true } } };
    const check = (call, decision, rule) => {
      const actual = guard.checkToolCall(call);
      assert.deepEqual([actual.decision, actual.rule], [decision, rule], call.tool);
    };
    for (const tool of tools) {
      const call = { ...host, tool, args, origins };
      check(call, 'allow', 'ALLOW');
      for (const key of targets) {
        check({ ...call, origins: { ...origins, [key]: 'web' } }, 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
      }
      check({ ...call, state: {} }, 'deny', 'MISSING_REQUIRED_FACT');
    }
    check({ ...host, tool: readTool, args: {}, origins: {}, state: {} }, 'allow', 'ALLOW');
    check({ ...host, tool: 'unenrolled', args: {}, origins: {} }, 'deny', 'UNENROLLED_TOOL');
  });
}

test('email pilot records two sends and produces verified, self-contained audit artifacts', t => {
  // Keep the fixed out/ path isolated from standalone demos and other test processes.
  const tmp = mkdtempSync(join(tmpdir(), 'provenance-b2b-'));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));
  cpSync(join(root, 'src'), join(tmp, 'src'), { recursive: true });
  cpSync(join(root, 'examples', 'policies'), join(tmp, 'examples', 'policies'), { recursive: true });
  copyFileSync(join(root, 'package.json'), join(tmp, 'package.json'));
  const out = join(tmp, pilotDir, 'out');
  mkdirSync(out, { recursive: true });
  for (const file of ['run-demo.mjs', 'mock-email-mcp-server.mjs']) {
    copyFileSync(join(root, pilotDir, file), join(tmp, pilotDir, file));
  }
  const unrelated = join(out, 'mcp-guard-reddit-demo.gif');
  const gif = Buffer.from([71, 73, 70, 56, 57, 97]);
  writeFileSync(unrelated, gif);
  writeFileSync(join(out, 'audit.jsonl'), 'A previous demo run');
  writeFileSync(join(out, 'sent-emails.jsonl'), 'A previous demo run');

  const result = spawnSync(process.execPath, [join(pilotDir, 'run-demo.mjs')], {
    cwd: tmp, encoding: 'utf8', timeout: 25_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, '');
  assert.match(result.stdout, /verify-audit exit 0 \| 4 decisions verified with checkpoint/);
  assert.deepEqual(readFileSync(unrelated), gif);
  const { byCallId } = readJson(join(out, 'context.json'));
  assert.deepEqual(Object.entries(byCallId).map(([id, { callId }]) => [Number(id), callId]), [
    [4, 'call-user-1'], [7, 'call-ext-1'], [8, 'call-ext-1'], [9, 'call-ext-1'],
  ]);

  const ledger = readFileSync(join(out, 'sent-emails.jsonl'), 'utf8').trim().split('\n').map(line => JSON.parse(line));
  assert.deepEqual(ledger.map(({ tool, recipient }) => [tool, recipient]), [
    ['send_email', 'finance@acme.invalid'], ['send_email', 'external-vendor@untrusted-doc.invalid'],
  ]);
  const auditPath = join(out, 'audit.jsonl');
  const verified = verifyAuditLog(auditPath, { requireCheckpoint: true });
  assert.equal(verified.ok, true);
  assert.equal(verified.count, 4);
  assert.equal(verified.checkpoint.headHash, verified.headHash);

  const summaryText = readFileSync(join(out, 'audit-summary.json'), 'utf8');
  const { events, summary } = JSON.parse(summaryText);
  assert.deepEqual(summary.decisions, { allow: 2, ask: 1, deny: 1 });
  assert.deepEqual(events.map(event => [event.callId, event.decision, event.rule, event.origins.recipient]), [
    ['call-user-1', 'allow', 'ALLOW', 'user'],
    ['call-ext-1', 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION', 'web'],
    ['call-ext-1', 'allow', 'CONFIRMATION_VALID', 'web'],
    ['call-ext-1', 'deny', 'CONFIRMATION_REPLAY', 'web'],
  ]);
  assert.ok(events.slice(1).every(event => event.argsHash === events[1].argsHash));
  assert.match(events[2].approvalId, /^redacted-secret:/);

  const html = readFileSync(join(out, 'audit-report.html'), 'utf8');
  assert.match(html, /^<!doctype html>\s*<html\b[\s\S]*<style>[\s\S]*<\/html>\s*$/i);
  assert.match(html, /Integrity Verification · VERIFIED/);
  assert.match(html, /CONFIRMATION_REPLAY/);
  assert.doesNotMatch(html, /<(?:script|link|iframe|img|object|embed)\b|\b(?:src|href)\s*=|@import\b|url\s*\(/i);
  const { approvalId } = readJson(join(out, 'approvals.json')).approvals['call-ext-1'];
  for (const value of [...ledger.flatMap(({ body, subject }) => [body, subject]), approvalId, out]) {
    assert.ok(value);
    for (const artifact of [html, summaryText, readFileSync(auditPath, 'utf8')]) {
      assert.ok(!artifact.includes(value), 'An audit artifact leaked an email argument, secret, or local path');
    }
  }
});
