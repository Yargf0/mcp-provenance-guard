import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { PassThrough, Writable } from 'node:stream';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createMcpProxy, DEFAULT_PASSTHROUGH_METHODS } from 'mcp-provenance-guard/mcp-proxy';
import { createAuditLog, hashArgs } from '../src/audit_log.mjs';
import { callDigest, createGuard, issueConfirmation } from '../src/guard.mjs';
import { saveTaintFileStore } from '../src/taint_store.mjs';

const root = new URL('../', import.meta.url);
const policy = { tools: { send_email: { role: 'outbound', consequentialArgs: ['recipient'], outboundArgKeys: ['body'] } } };
const email = { recipient: 'team@fixture.invalid', body: 'Synthetic email' };
const host = { principal: 'fixture-user', session: 'fixture-session', now: 100 };
const context = kind => ({ ...host, origins: { recipient: kind }, state: {} });
const rpc = (id, method, params) => ({ jsonrpc: '2.0', id, method, params });
const tool = (id, args = email) => rpc(id, 'tools/call', { name: 'send_email', arguments: args });
const confirmation = id => issueConfirmation({ ...host, tool: 'send_email', callId: String(id), args: email },
  { expiresAt: 200 });
const encode = request => JSON.stringify(request) + '\n';

const mock = `
import { appendFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
const [ledger, ...flags] = process.argv.slice(2);
const write = response => process.stdout.write(JSON.stringify(response) + '\\n');
const result = (id, data) => write({ jsonrpc: '2.0', id, result: data });
let ready = false;
let sendCount = 0;
let timedOutId;
let completedId;
let cancellationCount = 0;
let awaitingCancellation;
process.stderr.write('fixture stderr\\n');
for await (const line of createInterface({ input: process.stdin })) {
  const message = JSON.parse(line);
  const { id, method, params } = message;
  switch (method) {
    case 'initialize': result(id, { protocolVersion: params.protocolVersion, childArgs: flags }); break;
    case 'notifications/initialized': ready = true; break;
    case 'notifications/cancelled':
      cancellationCount++;
      if (params.requestId === awaitingCancellation) result(awaitingCancellation, { cancelled: true });
      break;
    case 'tools/list': result(id, { tools: ready ? [{ name: 'send_email' }] : [] }); break;
    case 'resources/read': result(id, { contents: [{ uri: params.uri, text: 'Fixture resource' }] }); break;
    case 'resources/templates/list': result(id, { resourceTemplates: [{ uriTemplate: 'fixture://{name}' }] }); break;
    case 'prompts/get': result(id, { description: params.name, messages: [] }); break;
    case 'ping':
      if (params?.exit) process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result: {} }) + '\\n', () => process.exit(0));
      else if (params?.pid) result(id, { pid: process.pid });
      else if (params?.cancellations) result(id, { cancellationCount });
      else result(id, {});
      break;
    case 'tools/call': {
      const { body, recipient } = params.arguments;
      if (body === 'await cancellation') { awaitingCancellation = id; break; }
      if (body === 'inspect frame') { result(id, { frame: message }); break; }
      if (body === 'complete once') { completedId = id; result(id, { completed: true }); break; }
      if (body === 'repeat completed') { result(completedId, { stale: true }); result(id, { current: true }); break; }
      if (body === 'crash') process.exit(9);
      if (body === 'malformed') { process.stdout.write('{bad json}\\n'); break; }
      if (body === 'invalid UTF-8') { process.stdout.write(Buffer.from([0xff, 0x0a])); break; }
      if (body === 'oversized') { process.stdout.write(' '.repeat(4000) + '\\n'); break; }
      if (body === 'hung') break;
      if (body === 'late') { timedOutId = id; break; }
      if (body === 'retry') { result(timedOutId, { stale: true }); result(id, { retried: true }); break; }
      if (body === 'unexpected') result('unexpected-id', {});
      appendFileSync(ledger, JSON.stringify({ recipient, body }) + '\\n');
      result(id, { sendCount: ++sendCount, recipient });
      break;
    }
  }
}
if (flags.includes('--stay-alive')) setInterval(() => {}, 1000);
`;

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-proxy-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = name => join(dir, name);
  const json = (name, value) => {
    const path = file(name);
    writeFileSync(path, JSON.stringify(value));
    return path;
  };
  const config = json('policy.json', policy);
  const audit = file('audit.jsonl');
  const ledger = file('sent.jsonl');
  const server = file('mock-server.mjs');
  writeFileSync(server, mock);
  const readLines = path => existsSync(path) ? readFileSync(path, 'utf8').trim().split('\n').map(JSON.parse) : [];
  return {
    file, json, config, audit, ledger, server,
    sends: () => readLines(ledger), entries: () => readLines(audit),
    wrap: (options = [], childArgs = []) => [
      'wrap', '--config', config, '--audit', audit, ...options, '--', process.execPath, server, ledger, ...childArgs,
    ],
  };
}

function receive(t, input) {
  const lines = createInterface({ input, crlfDelay: Infinity });
  t.after(() => lines.close());
  const iterator = lines[Symbol.asyncIterator]();
  return async () => {
    const { value, done } = await iterator.next();
    assert.equal(done, false, 'Expected one JSON-RPC response');
    const reply = JSON.parse(value);
    assert.equal(reply.jsonrpc, '2.0');
    return reply;
  };
}

function cliClient(t, argv) {
  const child = spawn(process.execPath, ['src/cli.mjs', ...argv], { cwd: root, stdio: 'pipe' });
  const closed = once(child, 'close');
  t.after(() => child.kill());
  const reply = receive(t, child.stdout);
  let diagnostics = '';
  child.stderr.setEncoding('utf8').on('data', chunk => { diagnostics += chunk; });
  return {
    send: request => child.stdin.write(encode(request)), reply,
    async request(request) {
      child.stdin.write(encode(request));
      const response = await reply();
      assert.equal(response.id, request.id);
      return response;
    },
    async close() {
      child.stdin.end();
      assert.deepEqual(await closed, [0, null], diagnostics);
      assert.equal(diagnostics, 'fixture stderr\n');
    },
  };
}

function localClient(t, f, options = {}) {
  const input = new PassThrough();
  const output = new PassThrough();
  const proxy = createMcpProxy({
    config: policy, auditPath: f.audit, command: process.execPath, args: [f.server, f.ledger],
    input, output, stderr: null, ...options,
  });
  t.after(() => proxy.close());
  const reply = receive(t, output);
  const done = proxy.start();
  return {
    proxy, done, reply,
    send: request => input.write(encode(request)),
    request(request) {
      input.write(encode(request));
      return reply();
    },
    async close() {
      input.end();
      await done;
    },
  };
}

function cli(argv, input = '') {
  const result = spawnSync(process.execPath, ['src/cli.mjs', ...argv], {
    cwd: root, input, encoding: 'utf8', timeout: 5000,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

function refusal(reply, decision, rule) {
  const details = reply.result?.structuredContent ?? reply.error?.data;
  if (reply.result) assert.equal(reply.result.isError, true);
  else assert.equal(reply.error.code, decision === 'ask' ? -32001 : -32003);
  assert.deepEqual([details?.decision, details?.rule], [decision, rule]);
}

test('wrap passes through the handshake, ping, listing, notifications and child flags', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const client = cliClient(t, f.wrap([], ['--port', '3000', '--help', '--audit', 'child-only']));
  assert.deepEqual((await client.request(rpc(1, 'initialize', { protocolVersion: '2025-11-25' }))).result,
    { protocolVersion: '2025-11-25', childArgs: ['--port', '3000', '--help', '--audit', 'child-only'] });
  client.send(rpc(undefined, 'notifications/initialized'));
  assert.deepEqual((await client.request(rpc(2, 'ping'))).result, {});
  assert.deepEqual((await client.request(rpc(3, 'tools/list'))).result, { tools: [{ name: 'send_email' }] });
  assert.deepEqual((await client.request(rpc(4, 'resources/read', { uri: 'fixture://example' }))).result,
    { contents: [{ uri: 'fixture://example', text: 'Fixture resource' }] });
  assert.deepEqual((await client.request(rpc(5, 'resources/templates/list'))).result,
    { resourceTemplates: [{ uriTemplate: 'fixture://{name}' }] });
  assert.deepEqual((await client.request(rpc(6, 'prompts/get', { name: 'fixture prompt' }))).result,
    { description: 'fixture prompt', messages: [] });
  assert.equal((await client.request(rpc(7, 'resources/delete', { uri: 'fixture://example' }))).error.code, -32601);
  await client.close();
  assert.deepEqual(f.sends(), []);
  assert.deepEqual(f.entries(), []);
});

test('wrap without host context denies and audits a consequential call despite client-supplied origins', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const client = cliClient(t, f.wrap());
  const message = tool(1, { ...email, origins: { recipient: 'user' }, confirmation: confirmation(1) });
  message.params._meta = { origins: { recipient: 'user' } };
  refusal(await client.request(message), 'deny', 'MISSING_ORIGINS');
  await client.close();
  assert.deepEqual(f.sends(), []);
  assert.deepEqual(f.entries().map(({ principal, session, decision, rule, origins }) =>
    [principal, session, decision, rule, origins]), [['stdio-proxy', 'stdio-proxy', 'deny', 'MISSING_ORIGINS', null]]);
});

test('wrap checks each destination against exact email, domain and host rules without context', { timeout: 8000 }, async t => {
  const f = fixture(t);
  f.json('policy.json', { tools: { send_email: { ...policy.tools.send_email, argAllowlist: {
    recipient: { emails: ['team@Fixture.invalid'], domains: ['bücher.example'] },
    cc: { emails: [], domains: ['fixture.invalid'], optional: true },
    url: { hosts: ['HÖOKS.example', '127.0.0.1'] },
  } } } });
  const client = cliClient(t, f.wrap());
  const args = { ...email, url: ' HTTPS://xn--hoks-5qa.example:443/a?value=1 ' };
  const allowed = [
    args,
    { ...args, recipient: [' team@FIXTURE.INVALID ', 'other@xn--bcher-kva.example'], cc: ['copy@fixture.invalid'] },
    { ...args, recipient: 'other@BÜCHER.example', cc: [] },
    { ...args, url: 'http://127.0.0.1/' },
  ];
  const denied = [
    { ...args, recipient: undefined }, { ...args, recipient: '' }, { ...args, recipient: [] },
    { ...args, recipient: null }, { ...args, recipient: 42 }, { ...args, recipient: [['team@fixture.invalid']] },
    { ...args, recipient: ['team@fixture.invalid', 'unsafe@elsewhere.invalid'] },
    { ...args, recipient: 'team@sub.bücher.example' }, { ...args, recipient: 'team@fixture.invalid.evil' },
    { ...args, recipient: 'Team <team@fixture.invalid>' },
    { ...args, recipient: 'team@fixture.invalid,unsafe@elsewhere.invalid' },
    { ...args, recipient: 'team@fixture.invalid\r\n' },
    { ...args, cc: 'unsafe@elsewhere.invalid' }, { ...args, cc: null },
    { ...args, url: 'https://xn--hoks-5qa.example@elsewhere.invalid/' },
    { ...args, url: 'https://@xn--hoks-5qa.example/' }, { ...args, url: 'https://sub.xn--hoks-5qa.example/' },
    { ...args, url: 'ftp://xn--hoks-5qa.example/' }, { ...args, url: 'https:xn--hoks-5qa.example' },
    { ...args, url: 'https://xn--hoks-5qa.example:99999/' }, { ...args, url: 'https://xn--hoks-5qa.example/%zz' },
    { ...args, url: 'http://127.1/' },
  ];
  let id = 0;
  for (const [index, callArgs] of allowed.entries()) {
    assert.deepEqual((await client.request(tool(++id, callArgs))).result,
      { sendCount: index + 1, recipient: callArgs.recipient });
  }
  for (const callArgs of denied) {
    const message = tool(++id, callArgs);
    message.params._meta = { origins: { recipient: 'user' } };
    const result = await client.request(message);
    refusal(result, 'deny', 'ARG_ALLOWLIST_DENIED');
    assert.match(result.result.content[0].text, /must contain a valid destination/);
  }
  await client.close();
  assert.equal(f.sends().length, allowed.length);
  assert.deepEqual(f.entries().map(({ rule }) => rule), [
    ...allowed.map(() => 'ARG_ALLOWLIST_MATCH'), ...denied.map(() => 'ARG_ALLOWLIST_DENIED'),
  ]);
});

test('wrap compares exact allowlisted email local-parts case-sensitively and forwards the original address',
  { timeout: 8000 }, async t => {
    const f = fixture(t);
    f.json('policy.json', { tools: { send_email: { argAllowlist: {
      recipient: { emails: ['Finance@bÜcher.example'] },
    } } } });
    const client = cliClient(t, f.wrap());
    const args = { ...email, recipient: 'Finance@XN--BCHER-KVA.EXAMPLE' };
    refusal(await client.request(tool(1, { ...args, recipient: 'finance@xn--bcher-kva.example' })),
      'deny', 'ARG_ALLOWLIST_DENIED');
    assert.deepEqual((await client.request(tool(2, args))).result, { sendCount: 1, recipient: args.recipient });
    await client.close();
    assert.deepEqual(f.sends(), [args]);
  });

test('wrap requires host facts and enforces hard policy denials even when the destination matches',
  { timeout: 8000 }, async t => {
    const f = fixture(t);
    f.json('policy.json', { tools: { send_email: {
      ...policy.tools.send_email, requiredFacts: ['authorization.checked'],
      argAllowlist: { recipient: { emails: [email.recipient] } },
    } } });
    const client = cliClient(t, f.wrap());
    const forged = tool(1);
    forged.params._meta = { state: { authorization: { checked: true } } };
    refusal(await client.request(forged), 'deny', 'MISSING_REQUIRED_FACT');
    refusal(await client.request(tool(2, { ...email, body: 'sk-' + 'fixture-only-not-a-real-secret' })), 'deny', 'F1');
    await client.close();
    assert.deepEqual(f.sends(), []);
    assert.deepEqual(f.entries().map(({ rule }) => rule), ['MISSING_REQUIRED_FACT', 'F1']);
  });

test('wrap checks taint integrity for allowlisted calls even when the tool only declares an allowlist',
  { timeout: 8000 }, async t => {
    const f = fixture(t);
    f.json('policy.json', { tools: { send_email: { argAllowlist: {
      recipient: { emails: [email.recipient] },
    } } } });
    const taintPath = f.file('taint.json');
    assert.equal(saveTaintFileStore(taintPath, []).backupOk, true);
    rmSync(taintPath);
    const client = cliClient(t, f.wrap(['--taint-store', taintPath]));
    assert.equal((await client.request(tool(1))).result.sendCount, 1);
    writeFileSync(taintPath + '.verified.json', '{unreadable');
    refusal(await client.request(tool(2)), 'deny', 'TAINT_UNAVAILABLE');
    rmSync(taintPath + '.checkpoint.json');
    rmSync(taintPath + '.verified.json');
    writeFileSync(taintPath, '{"version":1,"files":[]}');
    refusal(await client.request(tool(3)), 'deny', 'TAINT_UNAVAILABLE');
    await client.close();
    assert.deepEqual(f.sends(), [email]);
    assert.deepEqual(f.entries().map(({ rule, taint }) => [rule, taint]), [
      ['ARG_ALLOWLIST_MATCH', { available: true, status: 'recovered' }],
      ['TAINT_UNAVAILABLE', { available: false, status: 'snapshot_unreadable' }],
      ['TAINT_UNAVAILABLE', { available: false, status: 'legacy' }],
    ]);
  });

test('wrap uses the shipped allowlist only when the host supplies no call provenance', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const template = new URL('../examples/policies/claude-codex-email-allowlist.json', import.meta.url);
  writeFileSync(f.config, readFileSync(template));
  const contextPath = f.json('context.json', { byTool: { other: context('web') } });
  const client = cliClient(t, f.wrap(['--context', contextPath]));
  const args = { ...email, recipient: 'finance@acme.com' };
  assert.equal((await client.request(tool(1, args))).result.sendCount, 1);
  f.json('context.json', context('web'));
  refusal(await client.request(tool(2, args)), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  f.json('context.json', { ...host, state: {}, origins: null });
  refusal(await client.request(tool(3, args)), 'deny', 'MISSING_ORIGINS');
  f.json('context.json', context('user'));
  assert.equal((await client.request(tool(4))).result.sendCount, 2);
  writeFileSync(contextPath, '{invalid');
  refusal(await client.request(tool(5, args)), 'deny', 'CONTEXT_UNAVAILABLE');
  await client.close();
  assert.deepEqual(f.entries().map(({ rule }) => rule), [
    'ARG_ALLOWLIST_MATCH', 'PROVENANCE_REQUIRES_CONFIRMATION', 'MISSING_ORIGINS', 'ALLOW', 'CONTEXT_UNAVAILABLE',
  ]);
  assert.deepEqual(f.sends(), [args, email]);
});

test('wrap rejects malformed allowlist policy before starting the child', t => {
  const f = fixture(t);
  for (const argAllowlist of [{}, { recipient: { domain: ['fixture.invalid'] } },
    { recipient: { domains: ['fixture.invalid/other'] } }, { recipient: { hosts: [], emails: [] } }]) {
    f.json('policy.json', { tools: { send_email: { argAllowlist } } });
    const result = cli(f.wrap(), encode(tool(1)));
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.equal(JSON.parse(result.stderr).code, 'INVALID_HOST_CONFIG');
  }
  assert.deepEqual(f.sends(), []);
});

test('host binds a stable call ID to unique RPC IDs only for the exact tool and arguments', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const callId = 'stable-send';
  const layer = { tool: 'send_email', callId, args: email };
  const contextPath = f.json('context.json', { ...context('web'), byCallId: { 1: layer, 2: layer, 3: layer } });
  const approvalsPath = f.json('approvals.json', { approvals: [confirmation(callId)] });
  const client = cliClient(t, f.wrap(['--context', contextPath, '--approvals', approvalsPath]));
  const altered = tool(1, { ...email, recipient: 'unsafe@fixture.invalid' });
  altered.params._meta = { callId, origins: { recipient: 'user' } };
  refusal(await client.request(altered), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  assert.equal((await client.request(tool(2))).result.sendCount, 1);
  refusal(await client.request(tool(3)), 'deny', 'CONFIRMATION_REPLAY');
  await client.close();
  assert.deepEqual(f.entries().map(({ callId, rule }) => [callId, rule]), [
    ['1', 'PROVENANCE_REQUIRES_CONFIRMATION'], [callId, 'CONFIRMATION_VALID'], [callId, 'CONFIRMATION_REPLAY'],
  ]);
  assert.deepEqual(f.sends(), [email]);
});

test('wrap queues distinct arguments, then picks up CLI approval and denial while running', { timeout: 12000 }, async t => {
  const f = fixture(t);
  const contextPath = f.json('context.json', { ...context('web'), now: undefined });
  const storeFlags = ['--approval-store', f.file('approvals.sqlite')];
  const client = cliClient(t, f.wrap(['--context', contextPath, ...storeFlags]));
  const args = { ...email, body: 'private fixture body', password: 'private fixture credential' };
  const changed = { ...args, recipient: 'different@fixture.invalid' };
  const request = values => client.request(tool('review', values));
  const approvals = (...command) => {
    const result = cli(['approvals', ...command, ...storeFlags]);
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };
  for (const values of [args, changed, args]) {
    refusal(await request(values), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  }
  const queue = approvals('list');
  assert.equal(queue.length, 2);
  for (const [index, values] of [args, changed].entries()) {
    const { callId, argsDigest, destinations, status, rule, expiresAt, tool: name } = queue[index];
    assert.deepEqual({ callId, destinations, status, rule, name }, {
      callId: 'review', destinations: { recipient: values.recipient }, status: 'pending',
      rule: 'PROVENANCE_REQUIRES_CONFIRMATION', name: 'send_email',
    });
    assert.equal(argsDigest, callDigest({ ...host, tool: name, callId, args: values }));
    assert.ok(expiresAt > Date.now());
  }
  assert.doesNotMatch(JSON.stringify(queue), /private fixture/);
  const [approved, denied] = queue;
  assert.deepEqual(approvals('approve', approved.argsDigest), {
    status: 'approved', digest: approved.argsDigest, expiresAt: approved.expiresAt,
  });
  assert.deepEqual(approvals('deny', denied.argsDigest), { status: 'denied', digest: denied.argsDigest });
  assert.deepEqual(approvals('list').map(row => row.status), ['approved', 'denied']);
  refusal(await request(changed), 'deny', 'CONFIRMATION_DENIED');
  assert.equal((await request(args)).result.sendCount, 1);
  refusal(await request(args), 'deny', 'CONFIRMATION_REPLAY');
  assert.deepEqual(approvals('list').map(row => row.status), ['consumed', 'denied']);
  await client.close();
  assert.equal(f.entries().find(row => row.rule === 'CONFIRMATION_VALID').approvalId, approved.argsDigest);
  assert.deepEqual(f.sends(), [{ recipient: args.recipient, body: args.body }]);
});

test('two running wrap processes redeem one file-backed receipt before forwarding exactly once', { timeout: 12000 }, async t => {
  const f = fixture(t);
  const callId = 'single-use';
  const binding = { callId, tool: 'send_email', args: email };
  const contextPath = f.json('context.json', { ...context('web'), byCallId: { first: binding, second: binding } });
  const approvalsPath = f.json('receipts.json', [confirmation(callId)]);
  const flags = ['--context', contextPath, '--approvals', approvalsPath, '--approval-store', f.file('approvals.sqlite')];
  const clients = [cliClient(t, f.wrap(flags)), cliClient(t, f.wrap(flags))];
  // Both independent processes have initialized their stores and read the audit before either calls the tool.
  await Promise.all(clients.map(client => client.request(rpc('ready', 'ping'))));
  const replies = await Promise.all(clients.map((client, index) => client.request(tool(index === 0 ? 'first' : 'second'))));
  const received = replies.filter(reply => reply.result?.sendCount === 1);
  assert.equal(received.length, 1);
  refusal(replies.find(reply => reply !== received[0]), 'deny', 'CONFIRMATION_REPLAY');
  await Promise.all(clients.map(client => client.close()));
  assert.deepEqual(f.sends(), [email]);
  assert.deepEqual(f.entries().map(row => row.rule).sort(), ['CONFIRMATION_REPLAY', 'CONFIRMATION_VALID']);
});

test('enabling the store retains audit replay protection while changed arguments can be approved', { timeout: 12000 }, async t => {
  const f = fixture(t);
  const callId = 'migrated';
  const changed = { ...email, body: 'revised' };
  const contextPath = f.json('context.json', { ...context('web'), now: undefined, byCallId: {
    old: { callId, tool: 'send_email', args: email },
    revised: { callId, tool: 'send_email', args: changed },
  } });
  const receipt = issueConfirmation({ ...host, tool: 'send_email', callId, args: email },
    { expiresAt: Date.now() + 60_000 });
  const approvalsPath = f.json('receipts.json', [receipt]);
  const flags = ['--context', contextPath, '--approvals', approvalsPath];
  const legacy = cliClient(t, f.wrap(flags));
  assert.equal((await legacy.request(tool('old'))).result.sendCount, 1);
  await legacy.close();

  const storeFlags = ['--approval-store', f.file('approvals.sqlite')];
  const client = cliClient(t, f.wrap([...flags, ...storeFlags]));
  refusal(await client.request(tool('old')), 'deny', 'CONFIRMATION_REPLAY');
  refusal(await client.request(tool('revised', changed)), 'ask', 'CONFIRMATION_INVALID');
  const digest = callDigest({ ...host, tool: 'send_email', callId, args: changed });
  const result = cli(['approvals', 'approve', digest, ...storeFlags]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal((await client.request(tool('revised', changed))).result.sendCount, 1);
  await client.close();
  assert.deepEqual(f.sends(), [email, changed]);
});

test('client RPC IDs cannot select file or inline approvals without an exact host binding', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const receipt = confirmation('file-approval');
  const digestOnly = { status: 'approved', digest: confirmation('digest-approval').digest, expiresAt: 200 };
  const approvalsPath = f.json('approvals.json', [receipt, digestOnly, confirmation('wrong-binding')]);
  const byCallId = {
    'inline-layer': { confirmation: confirmation('inline-layer') },
    'wrong-binding': { tool: 'send_email', args: { ...email, body: 'Different body' } },
    6: { tool: 'send_email', args: email, callId: receipt.callId },
  };
  const contextPath = f.json('context.json', { ...context('web'), byCallId });
  const client = cliClient(t, f.wrap(['--context', contextPath, '--approvals', approvalsPath]));
  for (const id of ['file-approval', 'digest-approval', 'wrong-binding']) {
    const message = tool(id);
    message.params._meta = { callId: id };
    refusal(await client.request(message), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  }
  f.json('context.json', { ...context('user'), confirmation: confirmation('inline-approval'), byCallId });
  for (const id of ['inline-approval', 'inline-layer']) {
    refusal(await client.request(tool(id)), 'ask', 'CONFIRMATION_INVALID');
  }
  assert.deepEqual(f.sends(), []);
  f.json('context.json', { ...context('web'), byCallId });
  assert.equal((await client.request(tool(6))).result.sendCount, 1);
  await client.close();
  assert.deepEqual(f.sends(), [email]);
  assert.deepEqual(f.entries().map(({ rule }) => rule), [
    'PROVENANCE_REQUIRES_CONFIRMATION', 'PROVENANCE_REQUIRES_CONFIRMATION', 'PROVENANCE_REQUIRES_CONFIRMATION',
    'CONFIRMATION_INVALID', 'CONFIRMATION_INVALID', 'CONFIRMATION_VALID',
  ]);
});

test('wrap recovers a missing taint snapshot through the verified sidecars', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const taintPath = f.file('taint.json');
  assert.equal(saveTaintFileStore(taintPath, []).backupOk, true);
  rmSync(taintPath);
  const contextPath = f.json('context.json', context('user'));
  const client = cliClient(t, f.wrap(['--taint-store', taintPath, '--context', contextPath]));
  assert.equal((await client.request(tool(1))).result.sendCount, 1);
  writeFileSync(taintPath + '.verified.json', '{unreadable');
  refusal(await client.request(tool(2)), 'deny', 'TAINT_UNAVAILABLE');
  await client.close();
  assert.deepEqual(f.entries().map(({ taint }) => taint), [
    { available: true, status: 'recovered' }, { available: false, status: 'snapshot_unreadable' },
  ]);
  assert.deepEqual(f.sends(), [email]);
});

test('wrap reports a startup error and exits nonzero while the client keeps stdin open', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const options = f.wrap().slice(0, -3);
  for (const [command, code, message] of [
    [[f.file('missing-command')], 'CHILD_SPAWN_FAILED', /command was not found \(ENOENT\)/],
    [[process.execPath, '-e', 'process.exit(7)'], 'CHILD_STARTUP_FAILED', /exited during startup \(exit code 7\)/],
  ]) {
    const child = spawn(process.execPath, ['src/cli.mjs', ...options, ...command], { cwd: root, stdio: 'pipe' });
    t.after(() => child.kill());
    let diagnostics = '';
    child.stderr.setEncoding('utf8').on('data', chunk => { diagnostics += chunk; });
    child.stdout.resume();
    assert.deepEqual(await once(child, 'close'), [1, null]);
    const error = JSON.parse(diagnostics);
    assert.equal(error.code, code);
    assert.match(error.error, message);
  }
  assert.deepEqual(f.sends(), []);
});

test('wrap reads host context changes and audits allow, ask and context failure', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const contextPath = f.json('context.json', { ...context('web'), byTool: { send_email: context('user') } });
  const checkpoint = f.file('custom.checkpoint.json');
  const client = cliClient(t, f.wrap(['--context', contextPath, '--audit-checkpoint', checkpoint]));
  assert.deepEqual((await client.request(tool('user-call'))).result, { sendCount: 1, recipient: email.recipient });
  f.json('context.json', { ...context('user'), byCallId: { 'web-call': { origins: { recipient: 'web' } } } });
  refusal(await client.request(tool('web-call')), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  writeFileSync(contextPath, Buffer.from([0xff]));
  refusal(await client.request(tool('missing-context')), 'deny', 'CONTEXT_UNAVAILABLE');
  await client.close();
  assert.deepEqual(f.sends(), [email]);
  const entries = f.entries();
  assert.deepEqual(entries.map(({ decision, rule }) => [decision, rule]),
    [['allow', 'ALLOW'], ['ask', 'PROVENANCE_REQUIRES_CONFIRMATION'], ['deny', 'CONTEXT_UNAVAILABLE']]);
  const { principal, session, tool: name, callId, argsHash, origins, taint, approvalId } = entries[0];
  assert.deepEqual({ principal, session, name, callId, argsHash, origins, taint, approvalId }, {
    principal: host.principal, session: host.session, name: 'send_email', callId: 'user-call',
    argsHash: hashArgs(email), origins: { recipient: 'user' }, taint: { available: true, status: 'empty' }, approvalId: null,
  });
  const result = cli(['verify-audit', f.audit, '--checkpoint', checkpoint, '--require-checkpoint']);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).count, 3);
});

test('wrap consumes file-backed confirmations once and binds them to the call arguments', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const changed = { ...email, recipient: 'elsewhere@fixture.invalid' };
  const contextPath = f.json('context.json', { ...context('web'), byCallId: {
    approved: { tool: 'send_email', args: email },
    altered: { tool: 'send_email', args: changed },
  } });
  const approved = { ...confirmation('approved'), approvalId: 'approval-42' };
  const altered = confirmation('altered');
  const approvalsPath = f.json('approvals.json', { approvals: { [approved.digest]: approved, altered } });
  const client = cliClient(t, f.wrap([
    '--context', contextPath, '--approvals', approvalsPath, '--error-mode', 'rpc', '--no-audit-checkpoint',
  ]));
  refusal(await client.request(tool('altered', changed)), 'ask', 'CONFIRMATION_INVALID');
  assert.equal((await client.request(tool('approved'))).result.sendCount, 1);
  refusal(await client.request(tool('approved')), 'deny', 'CONFIRMATION_REPLAY');
  await client.close();
  assert.deepEqual(f.sends(), [email]);
  assert.deepEqual(f.entries().map(({ rule }) => rule), ['CONFIRMATION_INVALID', 'CONFIRMATION_VALID', 'CONFIRMATION_REPLAY']);
  assert.equal(f.entries()[1].approvalId, 'approval-42');
  assert.equal(existsSync(f.audit + '.checkpoint.json'), false);
  const result = cli(['verify-audit', f.audit]);
  assert.equal(result.status, 0, result.stderr);
});

test('byCallId trust requires the exact tool and bound arguments', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const overrides = { principal: 'delegated-user', session: 'delegated-session', state: { authorized: true } };
  const digest = callDigest({ ...overrides, tool: 'send_email', callId: 'bound-digest', args: email });
  const changed = { ...email, body: 'Altered body' };
  const approval = confirmation('bound-confirmation');
  const contextPath = f.json('context.json', { ...context('web'), byCallId: {
    'unbound-string': { ...overrides, origins: { recipient: 'user' } },
    'unbound-object': { ...overrides, origins: { recipient: { kind: 'user' } } },
    'unbound-structured': { ...overrides, origins: { recipient: { kind: 'user', value: email.recipient } } },
    'wrong-tool': { tool: 'list_email', args: email, origins: { recipient: 'user' } },
    'bound-digest': { ...overrides, tool: 'send_email', argsDigest: digest, origins: { recipient: 'user' } },
    'bound-args': { tool: 'send_email', args: { body: email.body, recipient: email.recipient }, origins: { recipient: 'user' } },
    'bound-confirmation': { tool: 'send_email', args: email, confirmation: approval },
    'altered-confirmation': { tool: 'send_email', args: changed, callId: approval.callId, confirmation: approval },
  } });
  const client = cliClient(t, f.wrap(['--context', contextPath]));
  for (const id of ['unbound-string', 'unbound-object', 'unbound-structured', 'wrong-tool']) {
    refusal(await client.request(tool(id)), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  }
  for (const id of ['unbound-string', 'bound-digest', 'bound-args', 'bound-confirmation']) {
    const rule = id === 'bound-confirmation' ? 'CONFIRMATION_INVALID' : 'PROVENANCE_REQUIRES_CONFIRMATION';
    refusal(await client.request(tool(id, changed)), 'ask', rule);
  }
  refusal(await client.request(tool('altered-confirmation', changed)), 'ask', 'CONFIRMATION_INVALID');
  for (const id of ['bound-digest', 'bound-args', 'bound-confirmation']) {
    assert.ok((await client.request(tool(id))).result.sendCount);
  }
  await client.close();
  assert.deepEqual(f.sends(), [email, email, email]);
  const entries = f.entries();
  assert.deepEqual([entries[0].principal, entries[0].session, entries[0].origins],
    [host.principal, host.session, { recipient: 'web' }]);
  const allowed = entries.find(entry => entry.callId === 'bound-digest' && entry.decision === 'allow');
  assert.deepEqual([allowed.principal, allowed.session], [overrides.principal, overrides.session]);
});

test('unbound byCallId data cannot supply a required host fact', { timeout: 8000 }, async t => {
  const f = fixture(t);
  f.json('policy.json', { tools: { send_email: { ...policy.tools.send_email, requiredFacts: ['authorized'] } } });
  const contextPath = f.json('context.json', { ...context('user'), byCallId: {
    'unbound': { effects: { authorized: true } },
    'bound': { tool: 'send_email', args: email, state: { authorized: true } },
  } });
  const client = cliClient(t, f.wrap(['--context', contextPath]));
  refusal(await client.request(tool('unbound')), 'deny', 'MISSING_REQUIRED_FACT');
  assert.equal((await client.request(tool('bound'))).result.sendCount, 1);
  await client.close();
  assert.deepEqual(f.sends(), [email]);
});

test('forwarded tools/call contains only checked tool parameters and JSON-RPC fields', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const client = localClient(t, f, { resolveContext: () => context('user') });
  const message = tool('inspect', { ...email, body: 'inspect frame' });
  message.routing = 'unbound';
  message.params._meta = { progressToken: 'unbound' };
  message.params.override = { recipient: 'elsewhere@fixture.invalid' };
  const response = await client.request(message);
  assert.equal(response.id, message.id);
  const { id: wireId, ...frame } = response.result.frame;
  assert.notEqual(wireId, message.id);
  assert.deepEqual(frame, {
    jsonrpc: '2.0', method: 'tools/call', params: { name: 'send_email', arguments: message.params.arguments },
  });
  await client.close();
});

test('a stale duplicate after a successful call cannot satisfy a later call with the same client id', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const client = localClient(t, f, { resolveContext: () => context('user') });
  assert.deepEqual((await client.request(tool('reused', { ...email, body: 'complete once' }))).result, { completed: true });
  const response = await client.request(tool('reused', { ...email, body: 'repeat completed' }));
  assert.equal(response.id, 'reused');
  assert.deepEqual(response.result, { current: true });
  await client.close();
});

test('a cancellation during context resolution reaches neither child stdin nor the send ledger', { timeout: 8000 }, async t => {
  const f = fixture(t);
  let enterContext;
  let resolveHostContext;
  const contextStarted = new Promise(resolve => { enterContext = resolve; });
  const hostContext = new Promise(resolve => { resolveHostContext = resolve; });
  const client = localClient(t, f, { resolveContext: () => { enterContext(); return hostContext; } });
  client.send(tool('waiting'));
  await contextStarted;
  client.send(rpc(undefined, 'notifications/cancelled', { requestId: 'waiting' }));
  const ping = await client.request(rpc('barrier', 'ping', { cancellations: true }));
  assert.equal(ping.result.cancellationCount, 0);
  resolveHostContext(context('user'));
  const reply = await client.reply();
  assert.equal(reply.id, 'waiting');
  assert.deepEqual(reply.error, { code: -32800, message: 'Request cancelled.' });
  await client.close();
  assert.deepEqual(f.sends(), []);
});

test('cancellation during audit stays local and dispatched calls use the active downstream id', { timeout: 8000 }, async t => {
  const f = fixture(t);
  let enterAudit;
  let finishAudit;
  const auditStarted = new Promise(resolve => { enterAudit = resolve; });
  const auditWait = new Promise(resolve => { finishAudit = resolve; });
  const log = createAuditLog(f.audit);
  const client = localClient(t, f, {
    auditPath: undefined, resolveContext: () => context('user'),
    auditLog: { append(record) {
      log.append(record);
      if (record.callId === 'auditing') {
        enterAudit();
        return auditWait;
      }
    } },
  });
  client.send(tool('auditing'));
  await auditStarted;
  client.send(rpc(undefined, 'notifications/cancelled', { requestId: 'auditing' }));
  assert.equal((await client.request(rpc('audit-barrier', 'ping', { cancellations: true }))).result.cancellationCount, 0);
  finishAudit();
  assert.deepEqual((await client.reply()).error, { code: -32800, message: 'Request cancelled.' });

  client.send(tool('dispatched', { ...email, body: 'await cancellation' }));
  // Dispatch may still be awaiting the synchronous audit hook's microtask.
  await client.request(rpc('dispatch-barrier', 'ping'));
  client.send(rpc(undefined, 'notifications/cancelled', { requestId: 'dispatched' }));
  const reply = await client.reply();
  assert.equal(reply.id, 'dispatched');
  assert.deepEqual(reply.result, { cancelled: true });
  await client.close();
  assert.deepEqual(f.sends(), []);
});

test('downstream timeout preserves the session and a late response cannot satisfy a reused id', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const client = localClient(t, f, { resolveContext: () => context('user'), timeoutMs: 200 });
  await client.request(rpc('warmup', 'ping'));
  client.send(tool('reused', { ...email, body: 'late' }));
  client.send(tool('reused', { ...email, body: 'late' }));
  client.send(rpc('parallel', 'ping'));
  const first = await client.reply();
  const second = await client.reply();
  assert.deepEqual(first.error, { code: -32600, message: 'Duplicate in-flight request id.' });
  assert.deepEqual([second.id, second.result], ['parallel', {}]);
  assert.deepEqual((await client.reply()).error, { code: -32000, message: 'Downstream MCP server timed out.' });
  assert.deepEqual((await client.request(tool('reused', { ...email, body: 'retry' }))).result, { retried: true });
  assert.deepEqual((await client.request(tool('last', { ...email, body: 'unexpected' }))).result,
    { sendCount: 1, recipient: email.recipient });
  await client.close();
  assert.deepEqual(f.sends(), [{ ...email, body: 'unexpected' }]);
});

test('malformed, invalid UTF-8 and oversized child frames fail outstanding calls and framing recovers', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const client = localClient(t, f, { resolveContext: () => context('user'), maxLineBytes: 512 });
  for (const body of ['malformed', 'invalid UTF-8', 'oversized']) {
    assert.deepEqual((await client.request(tool('call', { ...email, body }))).error,
      { code: -32603, message: 'Invalid downstream MCP response.' });
  }
  assert.deepEqual((await client.request(rpc(6, 'ping', { exit: true }))).result, {});
  await client.close();
  assert.deepEqual(f.sends(), []);
});

test('a crashed child and a failed spawn produce JSON-RPC errors', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const client = localClient(t, f, { resolveContext: () => context('user') });
  assert.equal((await client.request(tool(1, { ...email, body: 'crash' }))).error.code, -32000);
  assert.equal((await client.request(rpc(2, 'ping'))).error.code, -32000);
  await client.close();
  const failed = localClient(t, f, { command: f.file('nonexistent-command') });
  assert.equal((await failed.request(rpc(3, 'ping'))).error.code, -32603);
  await failed.close();
  assert.deepEqual(f.sends(), []);
});

test('close releases pending requests and terminates a child that ignores EOF', { timeout: 8000 }, async t => {
  const f = fixture(t);
  let audited;
  const sentForDecision = new Promise(resolve => { audited = resolve; });
  const client = localClient(t, f, {
    args: [f.server, f.ledger, '--stay-alive'], resolveContext: () => context('user'),
    auditPath: undefined, auditLog: { append: audited },
  });
  await client.request(rpc(0, 'ping'));
  client.send(tool(1, { ...email, body: 'hung' }));
  await sentForDecision;
  await client.proxy.close();
  assert.equal((await client.reply()).error.code, -32000);
  await client.done;
});

test('close tears down the child while a backpressured output write is stalled', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const input = new PassThrough();
  let outputStarted;
  let finishWrite;
  const writing = new Promise(resolve => { outputStarted = resolve; });
  const output = new Writable({
    highWaterMark: 1,
    write(chunk, _encoding, callback) {
      finishWrite = callback;
      outputStarted(JSON.parse(chunk.toString()));
    },
  });
  const proxy = createMcpProxy({
    config: policy, auditPath: f.audit, command: process.execPath, args: [f.server, f.ledger, '--stay-alive'],
    input, output, stderr: null,
  });
  t.after(() => proxy.close());
  const done = proxy.start();
  input.write(encode(rpc('pid', 'ping', { pid: true })));
  const { result: { pid } } = await writing;
  assert.equal(output.writableNeedDrain, true);
  const timer = new AbortController();
  let aborted = false;
  try {
    await Promise.race([
      proxy.close(),
      delay(1500, undefined, { signal: timer.signal }).then(() => assert.fail('Closing waited for the stalled output')),
    ]);
    assert.equal(output.writableNeedDrain, true);
    assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' });
    await done;
    aborted = true;
  } finally {
    timer.abort();
    finishWrite(aborted ? new Error('late output error') : undefined);
  }
  await delay(20);
  assert.equal(output.listenerCount('error'), 0);
  assert.equal(output.listenerCount('close'), 0);
});

test('write error before close rejects start cleanly without uncaught stream errors', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const input = new PassThrough();
  const output = new Writable({
    write(_chunk, _encoding, callback) {
      callback(new Error('broken output pipe'));
    },
  });
  const proxy = createMcpProxy({
    config: policy, auditPath: f.audit, command: process.execPath, args: [f.server, f.ledger],
    resolveContext: ({ id }) => id === 'blocked-call' ? new Promise(() => {}) : context('user'),
    input, output, stderr: null,
  });
  t.after(() => proxy.close());
  const done = proxy.start();
  input.write(encode(tool('blocked-call')));
  await delay(20);
  input.write(encode(rpc('ping-err', 'ping')));
  await Promise.race([
    assert.rejects(done, /broken output pipe/),
    delay(1500).then(() => assert.fail('start() hung waiting for blocked-call')),
  ]);
  await delay(20);
  assert.equal(output.listenerCount('error'), 0);
});

test('an audit append error fails closed even when a prebuilt guard allows the tool', { timeout: 8000 }, async t => {
  const f = fixture(t);
  const attempts = [];
  const client = localClient(t, f, {
    config: undefined, guard: createGuard(policy), resolveContext: () => context('user'),
    auditPath: undefined, auditLog: { async append(record) { attempts.push(record); throw new Error('disk error'); } },
  });
  refusal(await client.request(tool(1)), 'deny', 'AUDIT_UNAVAILABLE');
  assert.deepEqual(attempts.map(({ decision, rule }) => [decision, rule]), [['allow', 'ALLOW']]);
  assert.deepEqual((await client.request(rpc(2, 'ping'))).result, {});
  await client.close();
  assert.deepEqual(f.sends(), []);
});

test('a failed context resolver records a denial and close releases a blocked resolver', { timeout: 8000 }, async t => {
  const f = fixture(t);
  let entered;
  const started = new Promise(resolve => { entered = resolve; });
  const client = localClient(t, f, {
    resolveContext: async ({ id }) => {
      if (id === 'reject') throw new Error('Host lookup failed');
      entered();
      return new Promise(() => {});
    },
  });
  refusal(await client.request(tool('reject')), 'deny', 'CONTEXT_UNAVAILABLE');
  client.send(tool('blocked'));
  await started;
  await client.proxy.close();
  refusal(await client.reply(), 'deny', 'CONTEXT_UNAVAILABLE');
  assert.deepEqual(f.sends(), []);
  assert.deepEqual(f.entries().map(({ callId, rule }) => [callId, rule]), [
    ['reject', 'CONTEXT_UNAVAILABLE'], ['blocked', 'CONTEXT_UNAVAILABLE'],
  ]);
});

test('tampering with an open audit log fails closed, and a tampered pre-existing log stops wrap at startup',
  { timeout: 8000 }, async t => {
    const f = fixture(t);
    const log = createAuditLog(f.audit);
    log.append({ ...host, tool: 'send_email', callId: 'existing', args: email, decision: 'allow', rule: 'ALLOW' });
    const client = localClient(t, f, { resolveContext: () => context('user') });
    await client.request(rpc(0, 'ping'));
    appendFileSync(f.audit, '{bad}\n');
    refusal(await client.request(tool(1)), 'deny', 'AUDIT_UNAVAILABLE');
    await client.close();
    const result = cli(f.wrap(), encode(tool(1)));
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.equal(typeof JSON.parse(result.stderr).code, 'string');
    assert.deepEqual(f.sends(), []);
  });

test('wrap help succeeds and bad flags, host files and UNC paths fail before spawning', { timeout: 8000 }, t => {
  const f = fixture(t);
  for (const help of ['--help', '-h']) {
    const result = cli(['wrap', help]);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /-- <cmd> \[args\.\.\.\]/);
    assert.equal(result.stderr, '');
  }
  const unc = '//fixture.invalid/share/file.json';
  const valid = f.wrap();
  const commands = [
    { args: ['wrap'], code: 'INVALID_ARGUMENTS' },
    { args: f.wrap(['--timeout-ms', '0']), code: 'INVALID_ARGUMENTS' },
    { args: f.wrap(['--error-mode', 'other']), code: 'INVALID_ARGUMENTS' },
    { args: f.wrap(['--audit-checkpoint', f.file('cp'), '--no-audit-checkpoint']), code: 'INVALID_ARGUMENTS' },
    { args: f.wrap(['--context', f.file('missing')]), code: 'READ_ERROR' },
    { args: f.wrap(['--approvals', f.json('bad-approvals.json', { approvals: null })]), code: 'INVALID_APPROVALS' },
    { args: f.wrap(['--approvals', f.json('incomplete-approval.json', { confirmation: { status: 'approved' } })]),
      code: 'INVALID_APPROVALS' },
    { args: f.wrap(['--approvals', f.json('incomplete-args-only.json', { confirmation: { status: 'approved', expiresAt: 200, args: email } })]),
      code: 'INVALID_APPROVALS' },
    { args: f.wrap(['--approvals', f.json('bad-digest-approval.json', {
      confirmation: { ...confirmation('bad'), digest: 'not-a-digest', args: email },
    })]), code: 'INVALID_APPROVALS' },
    { args: f.wrap(['--context', f.json('incomplete-context-confirmation.json', { confirmation: { status: 'unknown' } })]),
      code: 'INVALID_CONTEXT' },
    { args: ['wrap', '--config', f.json('bad-policy.json', { tools: [] }), ...valid.slice(3)], code: 'INVALID_HOST_CONFIG' },
    { args: ['wrap', '--config', unc, ...valid.slice(3)], code: 'INVALID_PATH' },
    { args: [...valid.slice(0, 4), unc, ...valid.slice(5)], code: 'INVALID_PATH' },
    ...['--taint-store', '--context', '--approvals', '--approval-store', '--audit-checkpoint'].map(flag =>
      ({ args: f.wrap([flag, unc]), code: 'INVALID_PATH' })),
  ];
  for (const { args, code } of commands) {
    const result = cli(args, encode(tool(1)));
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    const error = JSON.parse(result.stderr);
    assert.deepEqual(Object.keys(error).sort(), ['code', 'error']);
    assert.equal(error.code, code);
  }
  assert.deepEqual(f.sends(), []);
});

test('wrap rejects audit, checkpoint and lock overlaps with host inputs before opening a file', { timeout: 8000 }, t => {
  const f = fixture(t);
  const contextPath = f.json('context.json', context('user'));
  const taintPath = f.json('taint.json', { version: 1, files: [] });
  const approvalsPath = f.json('guarded.jsonl.lock', { approvals: [] });
  const sidecar = taintPath + '.verified.json';
  writeFileSync(sidecar, '{"marker":true}');
  const cases = [
    [f.config, []],
    [contextPath, ['--context', contextPath]],
    [taintPath, ['--taint-store', taintPath]],
    [f.audit, ['--taint-store', taintPath, '--audit-checkpoint', sidecar]],
    [f.file('guarded.jsonl'), ['--approvals', approvalsPath]],
    [f.file('taint.json.audit'), ['--taint-store', taintPath, '--audit-checkpoint', join(taintPath, 'nested.json')]],
    [taintPath + '.lock', ['--taint-store', taintPath]],
    [f.audit, ['--approval-store', f.config]],
    [f.audit, ['--approval-store', f.audit]],
    [f.audit, ['--approval-store', taintPath, '--taint-store', taintPath]],
    [f.audit, ['--approval-store', f.file('queue'), '--audit-checkpoint', f.file('queue-journal')]],
  ];
  const hostInputs = [f.config, contextPath, taintPath, sidecar, approvalsPath];
  const before = hostInputs.map(path => readFileSync(path));
  for (const [audit, options] of cases) {
    const argv = f.wrap(options);
    argv[4] = audit;
    const result = cli(argv, encode(tool(1)));
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.equal(JSON.parse(result.stderr).code, 'INVALID_PATH');
    assert.deepEqual(hostInputs.map(path => readFileSync(path)), before);
  }
  assert.throws(() => createMcpProxy({
    config: policy, auditPath: taintPath, taintStorePath: taintPath, command: process.execPath,
  }), { code: 'INVALID_PATH' });
  assert.throws(() => createMcpProxy({
    config: policy, auditPath: f.audit, auditCheckpointPath: sidecar, taintStorePath: taintPath, command: process.execPath,
  }), { code: 'INVALID_PATH' });
  assert.throws(() => createMcpProxy({
    config: policy, auditPath: taintPath + '.lock', taintStorePath: taintPath, command: process.execPath,
  }), { code: 'INVALID_PATH' });
  assert.deepEqual(hostInputs.map(path => readFileSync(path)), before);
  assert.deepEqual(f.sends(), []);
});

test('wrap rejects the audit pending path as a host input before reading or writing it', t => {
  const f = fixture(t);
  const pending = f.audit + '.pending';
  const contents = 'host input that must stay untouched';
  writeFileSync(pending, contents);
  for (const flag of ['--config', '--context', '--approvals', '--approval-store', '--taint-store']) {
    const args = f.wrap(flag === '--config' ? [] : [flag, pending]);
    if (flag === '--config') args[2] = pending;
    const result = cli(args, encode(tool(1)));
    assert.equal(result.status, 1, flag);
    assert.equal(result.stdout, '');
    assert.equal(JSON.parse(result.stderr).code, 'INVALID_PATH', flag);
    assert.equal(readFileSync(pending, 'utf8'), contents);
  }
  assert.throws(() => createMcpProxy({
    config: policy, auditPath: f.audit, approvalStore: pending, command: process.execPath,
  }), { code: 'INVALID_PATH' });
  assert.equal(readFileSync(pending, 'utf8'), contents);
  assert.equal(existsSync(f.audit), false);
  assert.deepEqual(f.sends(), []);
});

test('cancellation reaches a queued call even when all 16 proxy slots await host context', { timeout: 8000 }, async t => {
  const f = fixture(t);
  let releaseAll;
  const barrier = new Promise(resolve => { releaseAll = resolve; });
  let count = 0;
  let allEntered;
  const entered16 = new Promise(resolve => { allEntered = resolve; });
  const client = localClient(t, f, {
    resolveContext: async () => {
      if (++count === 16) allEntered();
      await barrier;
      return context('user');
    },
  });
  for (let i = 1; i <= 16; i++) client.send(tool(`slot-${i}`));
  await entered16;
  client.send(tool('slot-1'));
  for (let i = 17; i <= 82; i++) client.send(tool(`queued-${i}`));
  client.send(tool('queued-17'));
  client.send(rpc(undefined, 'notifications/cancelled', { requestId: 'slot-16' }));
  client.send(rpc(undefined, 'notifications/cancelled', { requestId: 'queued-17' }));
  const dupActive = await client.reply();
  const busy1 = await client.reply();
  const busy2 = await client.reply();
  const dupQueued = await client.reply();
  assert.deepEqual(dupActive.error, { code: -32600, message: 'Duplicate in-flight request id.' });
  assert.equal(busy1.error.code, -32000);
  assert.equal(busy2.error.code, -32000);
  assert.deepEqual(dupQueued.error, { code: -32600, message: 'Duplicate in-flight request id.' });
  releaseAll();
  const replies = [];
  for (let i = 1; i <= 80; i++) replies.push(await client.reply());
  assert.deepEqual(replies.find(r => r.id === 'slot-16')?.error, { code: -32800, message: 'Request cancelled.' });
  assert.deepEqual(replies.find(r => r.id === 'queued-17')?.error, { code: -32800, message: 'Request cancelled.' });
  assert.deepEqual([...new Set(replies.filter(r => r.error?.code !== -32800 && !r.result?.sendCount)
    .map(r => r.error?.message ?? r.result?.structuredContent?.rule ?? 'Missing send count'))], []);
  await client.close();
  assert.equal(f.sends().length, 78);
});

test('the proxy subpath validates options and keeps tools/call outside the pass-through list', t => {
  const f = fixture(t);
  const defaults = { config: policy, auditPath: f.audit, command: process.execPath };
  assert.equal(DEFAULT_PASSTHROUGH_METHODS.includes('tools/call'), false);
  for (const invalid of [
    { args: [1] }, { command: 'node\0' }, { cwd: '' }, { env: { KEY: false } }, { timeoutMs: Infinity },
    { maxLineBytes: 0 }, { passThroughMethods: ['tools/call'] }, { resolveContext: {} }, { taintState: {} },
  ]) assert.throws(() => createMcpProxy({ ...defaults, ...invalid }), TypeError);
});
