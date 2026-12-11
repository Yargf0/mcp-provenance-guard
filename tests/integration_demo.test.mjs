import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, rmdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Readable, Writable } from 'node:stream';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createStdioMiddleware, issueConfirmation, validateHostConfig } from '../src/index.mjs';

const root = new URL('../', import.meta.url);
const configUrl = new URL('examples/host-config.json', root);
const context = {
  principal: 'fixture-user', session: 'fixture-session',
  origins: { recipient: 'user' }, state: { authorization: { checked: true } }, now: 100,
};
const args = { recipient: 'team@example.invalid', body: 'Synthetic report' };
const request = {
  jsonrpc: '2.0', id: 'report-1', method: 'tools/call', params: { name: 'send_report', arguments: args },
};
const confirmation = issueConfirmation({
  principal: context.principal, session: context.session, tool: request.params.name, callId: request.id, args,
}, { expiresAt: 200 });

async function assertBlocked({ host, message = request, guardOptions, decision = 'deny', rule }) {
  const config = JSON.parse(readFileSync(configUrl, 'utf8'));
  const input = Readable.from([JSON.stringify(message) + '\n']);
  let stdout = '';
  const output = new Writable({ write(chunk, _encoding, done) { stdout += chunk; done(); } });
  const sends = [];
  const middleware = createStdioMiddleware({
    config, guardOptions, context: host, input, output,
    downstream(checked) {
      sends.push(checked);
      return { jsonrpc: '2.0', id: checked.id, result: { ok: true } };
    },
  });
  await middleware.start();
  assert.equal(sends.length, 0);
  const reply = JSON.parse(stdout);
  assert.equal(reply.jsonrpc, '2.0');
  assert.equal(reply.id, message.id);
  assert.equal(reply.error.code, decision === 'ask' ? -32001 : -32003);
  assert.equal(reply.error.data.decision, decision);
  assert.equal(reply.error.data.rule, rule);
}

test('stdio does not send when origins are explicitly absent or omitted', async () => {
  await assertBlocked({ host: { ...context, origins: null }, rule: 'MISSING_ORIGINS' });
  const { origins, ...withoutOrigins } = context;
  await assertBlocked({ host: withoutOrigins, rule: 'INVALID_ENVELOPE' });
});

test('stdio does not send changed arguments after approval', async () => {
  const message = { ...request, params: { ...request.params, arguments: { ...args, body: 'Changed report' } } };
  const host = { ...context, origins: { recipient: 'web' }, confirmation };
  await assertBlocked({ host, message, decision: 'ask', rule: 'CONFIRMATION_INVALID' });
});

test('stdio does not send with an expired approval', async () => {
  const host = { ...context, origins: { recipient: 'web' }, confirmation, now: 201 };
  await assertBlocked({ host, decision: 'ask', rule: 'CONFIRMATION_INVALID' });
});

test('stdio does not send with a damaged store even for user provenance', async t => {
  const dir = mkdtempSync(fileURLToPath(new URL('.taint-store-integration-', root)));
  const taintStorePath = join(dir, 'damaged.json');
  t.after(() => {
    rmSync(taintStorePath, { force: true });
    rmdirSync(dir);
  });
  writeFileSync(taintStorePath, '{');
  await assertBlocked({ host: context, guardOptions: { taintStorePath }, rule: 'TAINT_UNAVAILABLE' });
});

test('webhook demo reports the loopback deliveries for each provenance decision', () => {
  const result = spawnSync(process.execPath, ['examples/demo.mjs'], {
    cwd: root, encoding: 'utf8', timeout: 5000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, '');
  assert.equal(validateHostConfig(JSON.parse(readFileSync(configUrl, 'utf8'))), true);
  const [title, endpoint, ...transcript] = result.stdout.split('\n');
  assert.equal(title, 'MCP Provenance Guard | Webhook demo');
  assert.match(endpoint, /^POST http:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/webhook  \(same URL for all four calls\)$/);
  assert.deepEqual(transcript, [
    'URL origins attested by the demo host. Counts come from the HTTP receiver.',
    '',
    'Step                       Origin    Decision  Rule                              HTTP  Total',
    '1. User entered URL        user      allow     ALLOW                             +1    1',
    '2. Read URL from document  document  ask       PROVENANCE_REQUIRES_CONFIRMATION  +0    1',
    '3. Confirm exact args      document  allow     CONFIRMATION_VALID                +1    2',
    '4. Replay confirmation     document  deny      CONFIRMATION_REPLAY               +0    2',
    '',
    'HTTP deliveries: 2 total',
    '',
  ]);
});

test('document flow sends only after approval and removes its temporary files', t => {
  const tmp = mkdtempSync(fileURLToPath(new URL('.document-flow-test-', root)));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));
  const result = spawnSync(process.execPath, ['examples/document-flow.mjs'], {
    cwd: root, encoding: 'utf8', timeout: 5000,
    env: { ...process.env, TMPDIR: tmp, TMP: tmp, TEMP: tmp },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, '');
  assert.deepEqual(JSON.parse(result.stdout), {
    recipient: 'team@example.invalid',
    callId: 'send-report-document',
    document: { id: 'req-1', decision: 'ask', rule: 'PROVENANCE_REQUIRES_CONFIRMATION', sends: 0 },
    missingOrigin: { id: 'req-2', decision: 'ask', rule: 'PROVENANCE_REQUIRES_CONFIRMATION', sends: 0 },
    confirmed: { id: 'req-3', decision: 'allow', rule: 'CONFIRMATION_VALID', sends: 1 },
    replay: { id: 'req-4', decision: 'deny', rule: 'CONFIRMATION_REPLAY', sends: 0 },
  });
  assert.deepEqual(readdirSync(tmp), []);
});
