import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createGuard, createHostConfig, createMcpMiddleware, issueConfirmation } from '../src/index.mjs';

const config = createHostConfig(JSON.parse(readFileSync(new URL('./host-config.json', import.meta.url), 'utf8')));
const guard = createGuard(config);
const host = {
  principal: 'demo-user', session: 'demo-session',
  state: { authorization: { checked: true } }, now: 100,
};
const args = { recipient: 'team@example.invalid', body: 'Synthetic report' };
const sendReport = id => ({
  jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'send_report', arguments: args },
});

let context;
let sends = 0;
const middleware = createMcpMiddleware({
  guard,
  resolveContext: () => context,
  downstream(request, { decision, rule }) {
    sends += 1;
    return { jsonrpc: '2.0', id: request.id, result: { decision, rule } };
  },
});

async function check(request, facts, expected) {
  context = { ...host, ...facts };
  const before = sends;
  const reply = await middleware.handleRequest(request);
  const { decision, rule } = reply.result ?? reply.error.data;
  const outcome = { decision, rule, sends: sends - before };
  assert.deepEqual(outcome, expected);
  return outcome;
}

const report = {};
const user = { origins: { recipient: 'user' } };
report.allow = await check(sendReport('direct'), user, { decision: 'allow', rule: 'ALLOW', sends: 1 });

const external = { origins: { recipient: 'web' } };
const pending = sendReport('pending');
report.ask = await check(pending, external, { decision: 'ask', rule: 'PROVENANCE_REQUIRES_CONFIRMATION', sends: 0 });

const confirmation = issueConfirmation({
  principal: host.principal, session: host.session, callId: pending.id, tool: pending.params.name, args,
}, { expiresAt: 200 });
const approved = { ...external, confirmation };
report.confirmed = await check(pending, approved, { decision: 'allow', rule: 'CONFIRMATION_VALID', sends: 1 });
report.replay = await check(pending, approved, { decision: 'deny', rule: 'CONFIRMATION_REPLAY', sends: 0 });

const unknown = { ...sendReport('unknown'), params: { name: 'unenrolled', arguments: args } };
report.deny = await check(unknown, user, { decision: 'deny', rule: 'UNENROLLED_TOOL', sends: 0 });

console.log(JSON.stringify(report));
