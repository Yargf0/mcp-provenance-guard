import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { createHostConfig } from '../src/host_config.mjs';
import { callDigest, checkToolCall, createGuard, issueConfirmation, markTaint } from '../src/guard.mjs';
import { loadTaintFileStore, markTaintFileStoreUnknown } from '../src/taint_store.mjs';

const config = createHostConfig({ tools: {
  distribute: { role: 'outbound', consequentialArgs: ['recipient'], requiredFacts: ['authorization.checked'], outboundArgKeys: ['body'] },
  other: { consequentialArgs: ['recipient'], requiredFacts: ['authorization.checked'] },
  view: { role: 'browser' },
} });
const envelope = (overrides = {}) => ({
  principal: 'fixture-user', session: 'fixture-session', callId: 'call-1', tool: 'distribute',
  args: { recipient: 'team@fixture.invalid', body: 'Synthetic fixture' },
  origins: { recipient: 'user' }, state: { authorization: { checked: true } }, now: 100,
  ...overrides,
});
const external = () => envelope({ origins: { recipient: 'web' } });

test('malformed envelopes fail closed and matcher compatibility does not grant enrollment', () => {
  const guard = createGuard(createHostConfig({ allowUnknownTool: true, toolMatchers: [{ pattern: /.*/, role: 'outbound' }] }));
  assert.equal(guard.checkToolCall(envelope()).rule, 'UNENROLLED_TOOL');
  assert.equal(guard.checkToolCall(envelope({ state: {
    resolved_paths: [{ path: '/fixture/old.txt', role: 'delete' }],
  } })).rule, 'UNENROLLED_TOOL');
  for (const malformed of [null, [], envelope({ tool: 5 }), envelope({ principal: '' }), envelope({ args: [] }),
    envelope({ state: null }), envelope({ origins: [] }), envelope({ sessionId: 'different' }),
    envelope({ callId: undefined }), envelope({ args: { object: new Date(0) } }),
    envelope({ args: { get recipient() { throw new Error('must not evaluate getters'); } } }),
    envelope({ state: { resolved_paths: [{}] } }),
    envelope({ state: { resolved_paths: [] }, resolved_paths: [{ path: '/fixture/old.txt', role: 'delete' }] }),
    envelope({ origins: { recipient: { kind: 'user', value: 'team@fixture.invalid', unexpected: true } } }),
  ]) {
    assert.equal(guard.checkToolCall(malformed).rule, 'INVALID_ENVELOPE');
  }
});

test('strict guard accepts the documented host aliases and denies missing facts and metadata', () => {
  const guard = createGuard(config);
  const { callId, session, state, ...call } = envelope();
  assert.equal(guard.checkToolCall({ ...call, call_id: callId, sessionId: session, effects: state }).decision, 'allow');
  const missing = guard.checkToolCall(envelope({ state: {} }));
  assert.equal(missing.rule, 'MISSING_REQUIRED_FACT');
  assert.match(missing.reason, /authorization\.checked/);
  const unchecked = guard.checkToolCall(envelope({ state: { authorization: { checked: false } } }));
  assert.equal(unchecked.decision, 'deny');
  assert.equal(unchecked.rule, 'MISSING_REQUIRED_FACT');
  assert.match(unchecked.reason, /authorization\.checked/);
  assert.equal(guard.checkToolCall(envelope({ origins: null })).rule, 'MISSING_ORIGINS');
  const { origins, ...withoutOrigins } = envelope();
  assert.equal(guard.checkToolCall(withoutOrigins).decision, 'deny');
});

test('external, conflicting, absent and unverified labels require confirmation', () => {
  const guard = createGuard(config);
  for (const origins of [{}, ...['web', 'archive', 'helper', 'document', 'conflicting', 'unknown'].map(kind => ({ recipient: kind })),
    { recipient: { kind: 'user', text: 'a different address' } },
    { recipient: { kind: 'user', value: 'elsewhere@fixture.invalid' } },
  ]) assert.equal(guard.checkToolCall(envelope({ origins })).decision, 'ask');
  assert.equal(guard.checkToolCall(envelope()).decision, 'allow');
  assert.equal(guard.checkToolCall(envelope({ origins: { recipient: {
    kind: 'user', text: 'Please deliver to team@fixture.invalid.',
  } } })).decision, 'allow');
});

test('user text must contain the complete consequential recipient', () => {
  const guard = createGuard(config);
  for (const text of ['send to extra-team@fixture.invalid', 'send to team@fixture.invalid.evil']) {
    const result = guard.checkToolCall(envelope({ origins: { recipient: { kind: 'user', text } } }));
    assert.equal(result.decision, 'ask', text);
    assert.equal(result.rule, 'PROVENANCE_REQUIRES_CONFIRMATION', text);
  }
});

test('core floors and asks retain their priority over a provenance confirmation', () => {
  const guard = createGuard(config);
  const call = envelope({ args: { body: '[synthetic secret]' }, origins: null, state: { secret_values: ['[synthetic secret]'] } });
  const approval = issueConfirmation(call, { expiresAt: 200 });
  assert.equal(guard.checkToolCall({ ...call, confirmation: approval }).rule, 'F1');
  const navigation = envelope({ tool: 'view', args: { url: 'https://accounts.invalid/' }, state: { login_origins: ['https://accounts.invalid'] } });
  const navGuard = createGuard(createHostConfig({ tools: { view: { capabilities: ['browser', 'browserNavigate'] } } }));
  assert.equal(navGuard.checkToolCall({ ...navigation, confirmation: issueConfirmation(navigation, { expiresAt: 200 }) }).rule, 'A2');
  assert.equal(navGuard.checkToolCall({ ...navigation, confirmation: { status: 'denied' } }).decision, 'deny');
});

test('missing required facts deny before core asks', () => {
  const guard = createGuard({ tools: { distribute: { role: 'messaging', requiredFacts: ['authorization.checked'] } } });
  assert.equal(guard.checkToolCall(envelope({ state: {} })).rule, 'MISSING_REQUIRED_FACT');
  assert.equal(guard.checkToolCall(envelope()).rule, 'A1');
});

test('call digest is canonical and confirmation binds the full invocation and expiry', () => {
  const guard = createGuard(config);
  const call = external();
  const approval = guard.issueConfirmation(call, { expiresAt: 200 });
  assert.match(callDigest(call), /^[a-f0-9]{64}$/);
  for (const change of [{ principal: 'another' }, { session: 'another' }, { tool: 'other' },
    { callId: 'call-2' }, { args: { ...call.args, body: 'changed' } },
    { now: 200 }, { now: 201 }]) {
    assert.equal(guard.checkToolCall({ ...call, ...change, confirmation: approval }).decision, 'ask');
  }
  const reordered = { ...call, args: { body: call.args.body, recipient: call.args.recipient } };
  assert.equal(callDigest(reordered), callDigest(call));
  assert.equal(callDigest({ ...call, now: undefined, confirmation: undefined }), callDigest(call));
  assert.equal(guard.checkToolCall({ ...reordered, confirmation: approval }).rule, 'CONFIRMATION_VALID');
  assert.equal(guard.checkToolCall({ ...call, confirmation: { status: 'denied' } }).rule, 'CONFIRMATION_DENIED');
});

test('configured clock and explicit binding receipts support calls that omit now', () => {
  const { now, origins, state, ...binding } = external();
  const guard = createGuard(config, { now: () => 100 });
  const call = { ...binding, state, origins };
  const { session, callId, ...receipt } = binding;
  assert.equal(guard.checkToolCall({ ...call, confirmation: {
    status: 'approved', expiresAt: 200, ...receipt, sessionId: session, call_id: callId,
  } }).rule, 'CONFIRMATION_VALID');
});

test('confirmation rejects conflicting identity aliases without consuming the approval', () => {
  const call = external();
  const approval = issueConfirmation(call, { expiresAt: 200 });
  const guard = createGuard(config);
  for (const change of [{ session_id: 'other' }, { call_id: 'other' }]) {
    const result = guard.checkToolCall({ ...call, confirmation: { ...approval, ...change } });
    assert.deepEqual([result.decision, result.rule], ['deny', 'INVALID_ENVELOPE']);
  }
  const { session, callId, ...receipt } = approval;
  assert.equal(guard.checkToolCall({ ...call, confirmation: {
    ...receipt, sessionId: session, session_id: 'other', callId,
  } }).rule, 'INVALID_ENVELOPE');
  assert.equal(guard.checkToolCall({ ...call, confirmation: {
    ...receipt, session_id: 'other', call_id: callId,
  } }).rule, 'CONFIRMATION_INVALID');
  assert.equal(guard.checkToolCall({ ...call, confirmation: {
    ...receipt, session_id: session, call_id: callId,
  } }).rule, 'CONFIRMATION_VALID');
});

test('confirmation is consumed once across both check entry points and copies of the receipt', () => {
  const call = external();
  const approval = issueConfirmation(call, { expiresAt: 200 });
  const guard = createGuard(config);
  assert.equal(checkToolCall(guard, { ...call, confirmation: approval }).decision, 'allow');
  assert.notEqual(guard.checkToolCall({ ...call, confirmation: { ...approval } }).decision, 'allow');
  assert.notEqual(guard.checkToolCall({ ...call, origins: { recipient: 'user' } }).decision, 'allow');
  assert.equal(checkToolCall(config, { ...call, confirmation: approval }).decision, 'allow');
  assert.notEqual(checkToolCall(config, { ...call, confirmation: approval }).decision, 'allow');
});

function fixture(t) {
  const root = mkdtempSync(fileURLToPath(new URL('../.guard-fixture-', import.meta.url)));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return { filePath: join(root, 'incoming.txt'), storePath: join(root, 'taint.json') };
}

test('markTaint links a document to session and digest, and detects changed bytes', t => {
  const { filePath, storePath } = fixture(t);
  const call = envelope();
  const content = call.args.recipient;
  writeFileSync(filePath, content);
  const guard = createGuard(config, { taintStorePath: storePath });
  const marked = guard.markTaint({ session: call.session, filePath, content, now: 1 });
  assert.equal(marked.ok, true);
  assert.equal(marked.entry.sha256, createHash('sha256').update(content).digest('hex'));
  const document = envelope({ origins: { recipient: { kind: 'document', path: filePath, sha256: marked.entry.sha256, text: content } } });
  assert.equal(guard.checkToolCall(document).rule, 'PROVENANCE_REQUIRES_CONFIRMATION');
  assert.equal(guard.checkToolCall({ ...document, session: 'other' }).rule, 'TAINT_UNVERIFIED');
  const approval = issueConfirmation(document, { expiresAt: 200 });
  writeFileSync(filePath, 'new contents');
  assert.equal(guard.checkToolCall({ ...document, confirmation: approval }).rule, 'TAINT_UNVERIFIED');
});

test('damaged, uncertain or rolled back configured stores fail closed even for user origins', t => {
  const { filePath, storePath } = fixture(t);
  writeFileSync(storePath, '{broken JSON');
  const damaged = createGuard(config, { taintStorePath: storePath });
  assert.equal(damaged.checkToolCall(envelope()).rule, 'TAINT_UNAVAILABLE');
  assert.equal(markTaintFileStoreUnknown(storePath, { now: () => 1 }).ok, true);
  assert.equal(damaged.checkToolCall(envelope()).rule, 'TAINT_UNAVAILABLE');
  const fresh = createGuard(config, { taintStorePath: filePath });
  const entry = { session: 'fixture-session', filePath: join(filePath, 'external.txt'), content: 'fixture', now: 1 };
  assert.equal(fresh.markTaint(entry).ok, true);
  for (const suffix of ['', '.checkpoint.json', '.verified.json']) rmSync(filePath + suffix);
  assert.equal(fresh.checkToolCall(envelope()).rule, 'TAINT_UNAVAILABLE');
});

test('in-memory taint evidence supports explicit state and refuses unknown snapshots', t => {
  const { filePath } = fixture(t);
  const call = envelope();
  const state = loadTaintFileStore();
  const result = markTaint({ state, chat: call.session, filePath, content: call.args.recipient, now: 1 });
  assert.equal(result.ok, true);
  assert.equal(state.files.size, 0);
  const origin = { kind: 'document', path: filePath, sha256: result.entry.sha256 };
  assert.equal(createGuard(config, { taintState: result.state }).checkToolCall(
    envelope({ origins: { recipient: origin } }),
  ).decision, 'ask');
  assert.equal(createGuard(config, { taintState: { ...state, ok: false, status: 'unreadable' } }).checkToolCall(call).decision, 'deny');
  assert.equal(createGuard(config, { taintState: null }).checkToolCall(call).rule, 'TAINT_UNAVAILABLE');
});

test('a failed disk mark preserves uncertainty across guard restarts', t => {
  const { filePath, storePath } = fixture(t);
  const guard = createGuard(config, { taintStorePath: storePath });
  writeFileSync(storePath + '.lock', 'synthetic busy store');
  const saved = guard.markTaint({ session: 'fixture-session', filePath, content: 'tainted fixture', now: 1 });
  assert.equal(saved.ok, false);
  assert.equal(saved.uncertaintyPersisted, true);
  rmSync(storePath + '.lock');
  assert.equal(createGuard(config, { taintStorePath: storePath }).checkToolCall(envelope()).rule, 'TAINT_UNAVAILABLE');
});

test('a loaded legacy taint snapshot cannot disappear within a guard instance', t => {
  const { storePath } = fixture(t);
  writeFileSync(storePath, JSON.stringify({ version: 1, files: [] }));
  const guard = createGuard(config, { taintStorePath: storePath });
  assert.equal(guard.checkToolCall(envelope()).decision, 'allow');
  rmSync(storePath);
  assert.equal(guard.checkToolCall(envelope()).rule, 'TAINT_UNAVAILABLE');
});
