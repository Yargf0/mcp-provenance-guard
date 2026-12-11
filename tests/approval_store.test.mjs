import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { callDigest, createGuard, issueConfirmation, openApprovalStore } from '../src/index.mjs';

const config = { tools: { send: { role: 'outbound', consequentialArgs: ['recipient'] } } };
const call = {
  tool: 'send', principal: 'user', session: 'session', callId: 'call', now: 100,
  args: { recipient: 'Team@example.invalid', body: 'private fixture body' },
  origins: { recipient: 'web' }, state: {},
};

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'approval-store-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'approvals.sqlite');
}

test('expiry is fixed across retries and expired approvals require a fresh decision', t => {
  const path = fixture(t);
  const store = openApprovalStore(path);
  const guard = createGuard(config, { approvalStore: path });
  const digest = callDigest(call);
  assert.equal(guard.checkToolCall(call).decision, 'ask');
  const [{ expiresAt }] = store.list();
  assert.equal(guard.checkToolCall({ ...call, now: expiresAt - 1 }).decision, 'ask');
  assert.equal(store.list()[0].expiresAt, expiresAt);
  assert.throws(() => store.decide(digest, 'approved', expiresAt), { code: 'APPROVAL_NOT_PENDING' });
  store.decide(digest, 'approved', expiresAt - 1);
  assert.equal(guard.checkToolCall({ ...call, now: expiresAt }).decision, 'ask');
  const [renewed] = store.list();
  assert.equal(renewed.status, 'pending');
  assert.ok(renewed.expiresAt > expiresAt);
  store.decide(digest, 'approved', expiresAt);
  assert.equal(guard.checkToolCall({ ...call, now: expiresAt }).rule, 'CONFIRMATION_VALID');
  const reopened = createGuard(config, { approvalStore: path });
  assert.equal(reopened.checkToolCall({ ...call, now: renewed.expiresAt }).rule, 'CONFIRMATION_REPLAY');
});

test('queue summaries omit payloads, secrets, and URL credentials while retaining the destination', t => {
  const path = fixture(t);
  const store = openApprovalStore(path);
  const guard = createGuard(config, { approvalStore: store });
  const args = {
    ...call.args, to: ['a@example.invalid', 'b@example.invalid'],
    url: 'https://private-name:private-password@fixture.invalid/private-path?private-token=1#private-fragment',
    headers: { authorization: 'private-bearer' }, target: 'private-configured-secret',
  };
  assert.equal(guard.checkToolCall({ ...call, args, state: { secret_values: [args.target] } }).decision, 'ask');
  assert.deepEqual(store.list()[0].destinations, {
    recipient: 'Team@example.invalid', to: args.to, url: 'https://fixture.invalid/[redacted]', target: '[redacted]',
  });
  assert.equal(readFileSync(path).includes('private-'), false);
  assert.equal(readFileSync(path).includes('private fixture body'), false);
});

test('a queued denial takes precedence over a valid external receipt', t => {
  const store = openApprovalStore(fixture(t));
  const guard = createGuard(config, { approvalStore: store });
  assert.equal(guard.checkToolCall(call).decision, 'ask');
  store.decide(callDigest(call), 'denied', call.now);
  const confirmation = issueConfirmation(call, { expiresAt: 200 });
  assert.equal(guard.checkToolCall({ ...call, confirmation }).rule, 'CONFIRMATION_DENIED');
  assert.equal(store.list()[0].status, 'denied');
});

test('an invalid or replaced database fails closed', t => {
  const path = fixture(t);
  writeFileSync(path, 'not a database');
  assert.throws(() => openApprovalStore(path), { code: 'APPROVAL_STORE_UNAVAILABLE' });
  rmSync(path);
  const guard = createGuard(config, { approvalStore: path });
  const confirmation = issueConfirmation(call, { expiresAt: 200 });
  renameSync(path, path + '.old');
  openApprovalStore(path);
  assert.equal(guard.checkToolCall({ ...call, confirmation }).rule, 'APPROVAL_STORE_UNAVAILABLE');
});
