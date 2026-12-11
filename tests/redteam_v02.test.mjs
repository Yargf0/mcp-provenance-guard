import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { argSource } from '../src/arg_sources.mjs';
import { createAuditLog } from '../src/audit_log.mjs';
import { callDigest, createGuard, issueConfirmation } from '../src/guard.mjs';
import { jsonSnapshot } from '../src/json_data.mjs';
import { createMcpMiddleware } from '../src/mcp_middleware.mjs';
import { createMcpProxy } from '../src/mcp_proxy.mjs';
import { PassThrough } from 'node:stream';

const recipient = 'team@fixture.invalid';
const email = { recipient, body: 'Synthetic email' };
const policy = { tools: { send_email: { role: 'outbound', consequentialArgs: ['recipient'], outboundArgKeys: ['body'] } } };
const identity = { principal: 'fixture-user', session: 'fixture-session' };
const context = { ...identity, origins: { recipient: 'web' }, state: {}, now: 100 };
const secrets = ['AKIA' + 'A1'.repeat(8), 'ASIA' + 'B2'.repeat(8),
  'github_pat_' + 'Ab1_'.repeat(7), 'xoxb-' + 'fixture-token-123456'];
const paths = [String.raw`C:\private-fixture\artifact.txt`, String.raw`\\fixture.invalid\share\artifact.txt`,
  '/private-fixture/artifact.txt', 'file:///private-fixture/artifact%20copy.txt'];
const server = `
import { appendFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
const [ledger, diagnostic] = process.argv.slice(2);
for await (const line of createInterface({ input: process.stdin })) {
  const { id, params } = JSON.parse(line);
  if (params) appendFileSync(ledger, JSON.stringify(params.arguments) + '\\n');
  if (diagnostic) {
    process.stderr.write('fixture stderr\\n');
    const split = diagnostic.indexOf('AKIA') + 6;
    await new Promise(resolve => process.stderr.write(diagnostic.slice(0, split), resolve));
    await new Promise(resolve => setTimeout(resolve, 40));
    process.stderr.write(diagnostic.slice(split));
  }
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result: { ok: true } }) + '\\n');
}
`;

const binding = (callId, args = email, host = identity) => ({ ...host, tool: 'send_email', callId, args });
const receipt = (id, args, host) => issueConfirmation(binding(id, args, host), { expiresAt: 200 });
const request = (id, args = email) => ({ jsonrpc: '2.0', id, method: 'tools/call',
  params: { name: 'send_email', arguments: args } });
const boundContext = messages => ({ ...context, byCallId: Object.fromEntries(
  messages.map(({ id, params }) => [id, { tool: params.name, args: params.arguments }]),
) });

function cli(args, input = '') {
  const result = spawnSync(process.execPath, ['src/cli.mjs', ...args], {
    cwd: new URL('../', import.meta.url), input, encoding: 'utf8', timeout: 5000,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'provenance-v02-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const audit = join(dir, 'audit.jsonl');
  const ledger = join(dir, 'sent.jsonl');
  const script = join(dir, 'server.mjs');
  writeFileSync(script, server);
  const json = (name, value) => {
    const path = join(dir, name);
    writeFileSync(path, JSON.stringify(value));
    return path;
  };
  const config = json('policy.json', policy);
  const contextPath = json('context.json', context);
  const approvalsPath = json('approvals.json', []);
  const lines = path => existsSync(path) ? readFileSync(path, 'utf8').trimEnd().split('\n').map(JSON.parse) : [];
  return {
    audit, approvalsPath, json,
    entries: () => lines(audit),
    wrap(messages, diagnostic) {
      const before = lines(ledger).length;
      const childArgs = diagnostic === undefined ? [] : [diagnostic];
      const result = cli(['wrap', '--config', config, '--audit', audit, '--context', contextPath,
        '--approvals', approvalsPath, '--error-mode', 'rpc', '--', process.execPath, script, ledger, ...childArgs],
      messages.map(message => JSON.stringify(message) + '\n').join(''));
      assert.equal(result.status, 0, result.stderr);
      const replies = new Map(result.stdout.trimEnd().split('\n').map(line => {
        const reply = JSON.parse(line);
        return [reply.id, reply];
      }));
      assert.equal(replies.size, messages.length);
      return { replies, sends: lines(ledger).slice(before), stderr: result.stderr };
    },
  };
}

function assertRefusal(reply, decision, rule) {
  assert.equal(reply.error?.code, decision === 'ask' ? -32001 : -32003, JSON.stringify(reply));
  assert.deepEqual([reply.error.data.decision, reply.error.data.rule], [decision, rule]);
}

test('wrap restores consumed confirmations across a process restart', t => {
  const f = fixture(t);
  const redactedId = paths[0];
  const approvals = [receipt('once'), receipt(redactedId), receipt('first-used-after-restart')];
  const firstCalls = [request('once'), request(redactedId)];
  f.json('context.json', boundContext(firstCalls));
  f.json('approvals.json', approvals);
  const first = f.wrap(firstCalls);
  assert.deepEqual(first.sends, [email, email]);
  assert.ok([...first.replies.values()].every(reply => reply.result?.ok));
  assert.deepEqual(f.entries().map(row => row.rule), ['CONFIRMATION_VALID', 'CONFIRMATION_VALID']);
  assert.ok(f.entries().some(row => row.callId.startsWith('redacted-path:')));

  const second = f.wrap(firstCalls);
  assert.deepEqual(second.sends, []);
  for (const reply of second.replies.values()) assertRefusal(reply, 'deny', 'CONFIRMATION_REPLAY');
  assert.deepEqual(f.entries().slice(2).map(row => row.rule), ['CONFIRMATION_REPLAY', 'CONFIRMATION_REPLAY']);

  const literalRedactedId = f.entries().find(row => row.callId.startsWith('redacted-path:')).callId;
  approvals.push(receipt(literalRedactedId));
  f.json('context.json', boundContext([request(literalRedactedId), request('first-used-after-restart')]));
  f.json('approvals.json', approvals);
  assert.deepEqual(f.wrap([request(literalRedactedId)]).sends, [email]);
  const log = createAuditLog(f.audit);
  log.append({ ...binding('first-used-after-restart'), decision: 'allow', rule: 'ALLOW' });
  log.append({ ...binding('first-used-after-restart'), decision: 'deny', rule: 'CONFIRMATION_VALID' });
  assert.deepEqual(f.wrap([request('first-used-after-restart')]).sends, [email]);
  assert.deepEqual(JSON.parse(readFileSync(f.approvalsPath, 'utf8')), approvals);
});

for (const keyed of [false, true]) {
  test(`wrap approval precedence with ${keyed ? 'keyed-object' : 'array'} receipts`, t => {
    const f = fixture(t);
    const changed = { ...email, body: 'Changed email' };
    const canonical = { status: 'approved', principal: identity.principal, session_id: identity.session,
      tool: 'send_email', call_id: 'args-match', args: { body: email.body, recipient }, expiresAt: 200 };
    const items = {
      'denied-by-id': receipt('denied-by-id'),
      identityDenial: { status: 'denied', ...identity, tool: 'send_email', call_id: 'denied-by-id' },
      'denied-by-digest': receipt('denied-by-digest'),
      digestDenial: { status: 'denied', digest: callDigest(binding('denied-by-digest')) },
      'bare-denial': keyed ? { status: 'denied' } : { status: 'denied', callId: 'bare-denial' },
      approvedDespiteDenial: receipt('bare-denial'),
      'args-match': receipt('args-match', changed),
      canonical,
      'digest-match': receipt('digest-match', changed),
      exactDigest: receipt('digest-match'),
      'wrong-identity': { status: 'denied', ...identity, tool: 'send_email', callId: 'wrong-identity', principal: 'other' },
      exactAfterUnrelated: receipt('wrong-identity'),
      'renew-expired-first': issueConfirmation(binding('renew-expired-first'), { expiresAt: 50 }),
      renewValid: issueConfirmation(binding('renew-expired-first'), { expiresAt: 200 }),
      altered: receipt('altered', changed),
    };
    f.json('approvals.json', { approvals: keyed ? items : Object.values(items) });
    const calls = ['denied-by-id', 'denied-by-digest', 'bare-denial', 'args-match', 'digest-match',
      'wrong-identity', 'renew-expired-first', 'altered'].map(id => request(id));
    f.json('context.json', boundContext(calls));
    const { replies, sends } = f.wrap(calls);
    assertRefusal(replies.get('denied-by-id'), 'deny', 'CONFIRMATION_DENIED');
    assertRefusal(replies.get('denied-by-digest'), 'deny', 'CONFIRMATION_DENIED');
    assertRefusal(replies.get('bare-denial'), 'deny', 'CONFIRMATION_DENIED');
    assertRefusal(replies.get('altered'), 'ask', 'CONFIRMATION_INVALID');
    for (const id of ['args-match', 'digest-match', 'wrong-identity', 'renew-expired-first']) {
      assert.deepEqual(replies.get(id).result, { ok: true });
    }
    assert.deepEqual(sends, [email, email, email, email]);
  });
}

test('explicit denied approval still blocks without byCallId even when user origin or argAllowlist matches', (t) => {
  const f = fixture(t);
  const allowPolicy = {
    ...policy,
    tools: {
      send_email: {
        ...policy.tools.send_email,
        argAllowlist: { recipient: { emails: [recipient] } },
      },
    },
  };
  f.json('policy.json', allowPolicy);
  f.json('context.json', {
    ...identity,
    now: 100,
    facts: { authorization: { checked: true } },
    origins: { recipient: 'user' },
  });
  f.json('approvals.json', {
    approvals: [
      { status: 'denied', callId: 'denied-no-bycallid', tool: 'send_email' },
    ],
  });
  const { replies, sends } = f.wrap([request('denied-no-bycallid')]);
  assertRefusal(replies.get('denied-no-bycallid'), 'deny', 'CONFIRMATION_DENIED');
  assert.deepEqual(sends, []);
});

test('text provenance rejects altered values and invisible token boundaries before forwarding', async () => {
  const cases = [
    [`\ufeff${recipient}`, recipient], [`${recipient}\ufeff`, recipient],
    [`"${recipient}"`, recipient], [`«${recipient}»`, recipient],
    [`${recipient}\t`, recipient], [`${recipient}\x1f`, recipient],
    ...['\ufeff', '\u200b', '\u202e'].flatMap(char => [
      [`team${char}@fixture.invalid`, `team${char}@fixture.invalid`],
      [recipient, `${char}${recipient}`], [recipient, `${recipient}${char}suffix`],
      [recipient, `${recipient}.${char}suffix`],
      ['1234', `${char}1234`], ['1234', `1234${char}56`], [`1234${char}56`, `1234${char}56`],
    ]),
    [recipient, `Send to \u202e "${recipient}"`],
  ];
  const guard = createGuard(policy);
  let sends = 0;
  let text;
  const middleware = createMcpMiddleware({
    guard, resolveContext: () => ({ ...context, origins: { recipient: { kind: 'user', text } } }),
    downstream: ({ id }) => { sends++; return { jsonrpc: '2.0', id, result: { ok: true } }; },
  });
  for (const [index, [value, source]] of cases.entries()) {
    text = source;
    assert.equal(argSource(value, { current: text }), 'none', JSON.stringify([value, text]));
    assertRefusal(await middleware.handleRequest(request(`origin-${index}`, { ...email, recipient: value })),
      'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  }
  assert.equal(sends, 0);
  text = `Please deliver to ${recipient}.`;
  assert.equal(argSource(recipient, { current: text }), 'current');
  assert.deepEqual((await middleware.handleRequest(request('literal'))).result, { ok: true });
  assert.equal(sends, 1);
});

test('rejected structured user provenance is unverified in audit JSONL and report JSON', t => {
  const f = fixture(t);
  const origins = {
    missing: { kind: 'user' },
    value: { kind: 'user', value: 'elsewhere@fixture.invalid' },
    text: { kind: 'user', text: 'Send to elsewhere@fixture.invalid' },
    mixed: { kind: 'user', value: recipient, text: `Send to ${recipient}\u200b.example` },
    matching: { kind: 'user', value: recipient, text: `Please deliver to ${recipient}.` },
  };
  f.json('context.json', { ...context, byCallId: Object.fromEntries(Object.entries(origins)
    .map(([id, origin]) => [id, { tool: 'send_email', args: email, origins: { recipient: origin } }])) });
  const { replies, sends } = f.wrap(Object.keys(origins).map(id => request(id)));
  assert.deepEqual(sends, [email]);
  for (const id of ['missing', 'value', 'text', 'mixed']) {
    assertRefusal(replies.get(id), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  }
  const result = cli(['report-audit', f.audit, '--format', 'json']);
  assert.equal(result.status, 0, result.stderr);
  for (const rows of [f.entries(), JSON.parse(result.stdout).events]) {
    assert.equal(rows.length, 5);
    for (const row of rows) assert.deepEqual(row.origins, { recipient: row.callId === 'matching' ? 'user' : 'unverified' });
  }
});

test('audit JSONL and all report formats redact credential families and absolute paths', t => {
  const f = fixture(t);
  const log = createAuditLog(f.audit);
  for (const [index, secret] of secrets.entries()) {
    log.append({ ...binding(secret), decision: 'deny', rule: 'FIXTURE', approvalId: paths[index],
      origins: { [secret]: 'user', recipient: { kind: secret } }, taint: { available: true, status: secret } });
  }
  const reports = ['html', 'json', 'csv'].map(format => {
    const result = cli(['report-audit', f.audit, '--format', format]);
    assert.equal(result.status, 0, result.stderr);
    return result.stdout;
  });
  for (const output of [readFileSync(f.audit, 'utf8'), ...reports]) {
    assert.match(output, /redacted-secret:/);
    assert.match(output, /redacted-path:/);
    for (const raw of [...secrets, ...paths, 'private-fixture', 'artifact.txt']) assert.ok(!output.includes(raw));
  }
});

test('CLI invalid host config and child stderr omit credentials and paths', t => {
  const f = fixture(t);
  for (const [sensitive, label] of [...secrets.map(value => [value, 'secret']), ...paths.map(value => [value, 'path'])]) {
    const config = f.json('invalid.json', { [sensitive]: true });
    const result = cli(['--config', config]);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.deepEqual(JSON.parse(result.stderr),
      { error: `Invalid host config field: config.[redacted-${label}]`, code: 'INVALID_HOST_CONFIG' });
  }

  const spacedPath = String.raw`C:\private fixture\My Report.txt`;
  const diagnostic = `spawn failed: ${secrets.join(' ')} at ${paths.join(' ')} '${spacedPath}'\npath:${spacedPath}\r\n` +
    'fixture complete https://fixture.invalid/resource ./local.txt';
  const { stderr, sends } = f.wrap([{ jsonrpc: '2.0', id: 'diagnostic-ping', method: 'ping' }], diagnostic);
  assert.deepEqual(sends, []);
  assert.equal(stderr, `fixture stderr\nspawn failed: ${secrets.map(() => '[redacted-secret]').join(' ')} at ` +
    `${paths.map(() => '[redacted-path]').join(' ')} '[redacted-path]'\npath:[redacted-path]\r\n` +
    'fixture complete https://fixture.invalid/resource ./local.txt');
});

test('direct append without args marks user evidence unverified, ignores meta getters, and async readEntries works', async t => {
  const f = fixture(t);
  const log = createAuditLog(f.audit);
  let getterCalled = false;
  const meta = {
    originStatuses: { a: 'web' },
    get extra() { getterCalled = true; return 'triggered'; },
  };
  const entry = log.append({
    ...binding('no-args'), args: undefined, decisionMeta: meta,
    origins: { a: 'user', b: { kind: 'user', value: 'x' }, c: { kind: 'user', text: 'x' } },
    decision: 'ask', rule: 'PROVENANCE_REQUIRES_CONFIRMATION',
  });
  assert.equal(getterCalled, false);
  assert.deepEqual(entry.origins, { a: 'web', b: 'unverified', c: 'unverified' });

  const input = new PassThrough();
  const output = new PassThrough();
  const asyncLog = {
    append: r => log.append(r),
    async readEntries() {
      return [{ ...binding('async-used'), decision: 'allow', rule: 'CONFIRMATION_VALID' }];
    },
  };
  const proxy = createMcpProxy({
    config: policy, auditPath: undefined, auditLog: asyncLog, errorMode: 'rpc',
    command: process.execPath, args: ['-e', 'process.stdin.resume()'],
    resolveContext: () => ({ ...context, confirmation: receipt('async-used') }),
    input, output, stderr: null,
  });
  t.after(() => proxy.close());
  const done = proxy.start();
  let replyText = '';
  output.on('data', chunk => { replyText += chunk.toString(); });
  input.end(JSON.stringify(request('async-used')) + '\n');
  await done;
  assertRefusal(JSON.parse(replyText), 'deny', 'CONFIRMATION_REPLAY');
});

test('negative zero canonicalizes through snapshots, call digests and in-memory MCP middleware', async () => {
  const args = { ...email, amount: -0, nested: [-0, { count: -0 }] };
  const canonical = { ...email, amount: 0, nested: [0, { count: 0 }] };
  const snapshot = jsonSnapshot(args, { freeze: true });
  assert.deepEqual(snapshot, canonical);
  assert.ok(Object.is(snapshot.amount, 0) && Object.is(snapshot.nested[0], 0) && Object.is(snapshot.nested[1].count, 0));
  assert.ok(Object.is(args.amount, -0));
  assert.equal(callDigest(binding('zero', args)), callDigest(binding('zero', canonical)));
  const observed = [];
  const middleware = createMcpMiddleware({
    config: policy,
    resolveContext: (_message, { args }) => { observed.push(args); return { ...context, confirmation: receipt('zero', canonical) }; },
    recordDecision(envelope, { rule }) { observed.push(envelope.args); assert.equal(rule, 'CONFIRMATION_VALID'); },
    downstream(message) {
      observed.push(message.params.arguments);
      return { jsonrpc: '2.0', id: message.id, result: { ok: true } };
    },
  });
  assert.deepEqual((await middleware.handleRequest(request('zero', args))).result, { ok: true });
  assert.deepEqual(observed, [canonical, canonical, canonical]);
});
