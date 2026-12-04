import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createGuard, createHostConfig, createMcpMiddleware, issueConfirmation } from '../src/index.mjs';

function readTrackedDocument(guard, session, filePath) {
  const content = readFileSync(filePath);
  const marked = guard.markTaint({ session, filePath, content });
  assert.equal(marked.ok, true, marked.reason);
  return {
    text: content.toString('utf8'),
    origin: { kind: 'document', path: marked.entry.path, sha256: marked.entry.sha256 },
  };
}

function normalizeRecipient(tracked) {
  return { value: tracked.text.trim().toLowerCase(), origin: tracked.origin };
}

const config = createHostConfig(JSON.parse(readFileSync(new URL('./host-config.json', import.meta.url), 'utf8')));
const dir = mkdtempSync(join(tmpdir(), 'provenance-document-flow-'));
try {
  const filePath = join(dir, 'contacts.txt');
  writeFileSync(filePath, '  TEAM@EXAMPLE.INVALID  ');
  const guard = createGuard(config, { taintStorePath: join(dir, 'taint.json') });
  const principal = 'demo-user';
  const session = 'demo-session';
  const tool = 'send_report';
  const callId = 'send-report-document';
  const { value, origin } = normalizeRecipient(readTrackedDocument(guard, session, filePath));
  const args = { recipient: value, body: 'Synthetic report' };

  let context;
  let sends = 0;
  const middleware = createMcpMiddleware({
    guard,
    resolveContext: () => context,
    downstream(request, { decision, rule, callId }) {
      assert.deepEqual(request.params.arguments, args);
      sends += 1;
      const structuredContent = { decision, rule, callId };
      return { jsonrpc: '2.0', id: request.id, result: {
        content: [{ type: 'text', text: JSON.stringify(structuredContent) }],
        structuredContent,
      } };
    },
  });

  async function check(id, facts, expected) {
    context = { principal, session, callId, state: { authorization: { checked: true } }, now: 100, ...facts };
    const request = { jsonrpc: '2.0', id, method: 'tools/call', params: { name: tool, arguments: args } };
    const before = sends;
    const reply = await middleware.handleRequest(request);
    assert.equal(reply.id, id);
    const result = reply.result?.structuredContent ?? reply.error.data;
    if (reply.result) assert.deepEqual(reply.result.content, [{ type: 'text', text: JSON.stringify(result) }]);
    assert.equal(result.callId, callId);
    const outcome = { decision: result.decision, rule: result.rule, sends: sends - before };
    assert.deepEqual(outcome, expected);
    return { id, ...outcome };
  }

  const report = { recipient: value, callId };
  const origins = { recipient: origin };
  const needsConfirmation = { decision: 'ask', rule: 'PROVENANCE_REQUIRES_CONFIRMATION', sends: 0 };
  report.document = await check('req-1', { origins }, needsConfirmation);
  // Simulate a host that kept only the normalized string.
  report.missingOrigin = await check('req-2', { origins: {} }, needsConfirmation);

  const confirmation = issueConfirmation({ principal, session, tool, callId, args }, { expiresAt: 200 });
  const approved = { origins, confirmation };
  report.confirmed = await check('req-3', approved, { decision: 'allow', rule: 'CONFIRMATION_VALID', sends: 1 });
  report.replay = await check('req-4', approved, { decision: 'deny', rule: 'CONFIRMATION_REPLAY', sends: 0 });
  console.log(JSON.stringify(report));
} finally {
  rmSync(dir, { recursive: true, force: true });
}
