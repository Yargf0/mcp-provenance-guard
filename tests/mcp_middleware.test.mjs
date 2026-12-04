import test from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { setImmediate } from 'node:timers/promises';
import { createGuard, issueConfirmation } from '../src/guard.mjs';
import { createMcpMiddleware, createStdioMiddleware } from '../src/mcp_middleware.mjs';

const config = { tools: {
  distribute: { role: 'outbound', consequentialArgs: ['recipient'], requiredFacts: ['authorization.checked'], outboundArgKeys: ['body'] },
  other: { consequentialArgs: ['recipient'] },
  view: { capabilities: ['browser', 'browserNavigate'] },
} };
const context = (patch = {}) => ({
  principal: 'fixture-user', session: 'fixture-session',
  origins: { recipient: 'user' }, state: { authorization: { checked: true } }, now: 100,
  ...patch,
});
const external = () => context({ origins: { recipient: 'web' } });
const args = () => ({ recipient: 'team@fixture.invalid', body: 'Synthetic fixture' });
const request = (name = 'distribute', values = args(), id = 42) => ({
  jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: values },
});
const approval = (options = {}) => issueConfirmation({
  principal: 'fixture-user', session: 'fixture-session', callId: '42', tool: 'distribute', args: args(),
  ...options,
}, { expiresAt: 200 });

function sender() {
  const calls = [];
  return {
    calls,
    downstream(message, meta) {
      calls.push({ message, meta });
      return { jsonrpc: '2.0', id: message.id, result: { ok: true } };
    },
  };
}

function assertBlocked(reply, calls, decision, rule, callId = '42') {
  assert.equal(reply.jsonrpc, '2.0');
  assert.equal(reply.error.code, decision === 'ask' ? -32001 : -32003);
  assert.equal(reply.error.data.decision, decision);
  assert.equal(reply.error.data.rule, rule);
  assert.equal(reply.error.data.callId, callId);
  assert.equal(typeof reply.error.data.reason, 'string');
  assert.equal(calls.length, 0);
}

test('allow forwards one checked copy, preserving MCP metadata and JSON values', async () => {
  const { calls, downstream } = sender();
  const message = request('distribute', { ...args(), nested: [null, { label: 'fixture' }] });
  message.params._meta = { progressToken: 'fixture-progress' };
  const middleware = createMcpMiddleware({ guard: createGuard(config), context: context(), downstream });
  assert.deepEqual(await middleware.handleRequest(message), { jsonrpc: '2.0', id: 42, result: { ok: true } });
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].message, message);
  assert.notStrictEqual(calls[0].message.params.arguments, message.params.arguments);
  assert.equal(calls[0].meta.callId, '42');
});

test('policy denies unenrolled tools, F1, explicit denial and missing trusted facts or origins', async () => {
  const secret = '[fixture secret marker]';
  const secretArgs = { ...args(), body: secret };
  const cases = [
    [request('unenrolled'), context(), 'UNENROLLED_TOOL'],
    [request('distribute', secretArgs), context({
      state: { secret_values: [secret] }, origins: null, confirmation: approval({ args: secretArgs }),
    }), 'F1'],
    [request(), context({ outbound_text: [secret], state: { secret_values: [secret] } }), 'F1'],
    [request(), context({ confirmation: { status: 'denied' } }), 'CONFIRMATION_DENIED'],
    [request(), context({ state: {} }), 'MISSING_REQUIRED_FACT'],
    [request(), context({ origins: null }), 'MISSING_ORIGINS'],
    [request(), context({ origins: undefined }), 'INVALID_ENVELOPE'],
  ];
  for (const [message, host, rule] of cases) {
    const { calls, downstream } = sender();
    const reply = await createMcpMiddleware({ config, context: host, downstream }).handleRequest(message);
    assertBlocked(reply, calls, 'deny', rule);
    assert.equal(reply.id, message.id);
    assert.equal(JSON.stringify(reply).includes(secret), false);
    if (rule === 'F1') assert.equal(typeof reply.error.data.fix, 'string');
  }
});

test('external, absent and conflicting argument provenance ask before forwarding', async () => {
  for (const origins of [{ recipient: 'web' }, {}, { recipient: { kind: 'user', value: 'elsewhere@fixture.invalid' } }]) {
    const { calls, downstream } = sender();
    const middleware = createMcpMiddleware({ config, context: context({ origins }), downstream });
    assertBlocked(await middleware.handleRequest(request()), calls, 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  }
});

test('MCP error mode reports policy refusals as tool results without leaking arguments', async () => {
  const { calls, downstream } = sender();
  const secret = '[fixture secret marker]';
  const cases = [
    [args(), external(), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION'],
    [{ ...args(), body: secret }, context({ state: { secret_values: [secret] } }), 'deny', 'F1'],
  ];
  for (const [values, host, decision, rule] of cases) {
    const middleware = createMcpMiddleware({ config, context: host, downstream, errorMode: 'mcp' });
    const reply = await middleware.handleRequest(request('distribute', values));
    assert.equal(reply.jsonrpc, '2.0');
    assert.equal(reply.id, 42);
    assert.equal(reply.error, undefined);
    const { content, structuredContent, isError } = reply.result;
    assert.equal(isError, true);
    assert.deepEqual(content, [{
      type: 'text',
      text: `${decision === 'ask' ? 'Confirmation required' : 'Tool call denied'}. ${structuredContent.reason}`,
    }]);
    assert.deepEqual([structuredContent.decision, structuredContent.rule, structuredContent.callId], [decision, rule, '42']);
    assert.equal(typeof structuredContent.reason, 'string');
    assert.equal(JSON.stringify(reply).includes(secret), false);
  }
  assert.equal(calls.length, 0);
});

test('MCP error mode preserves JSON-RPC validation and the allowed downstream response', async () => {
  const { calls, downstream } = sender();
  const options = { config, context: context(), downstream };
  assert.throws(() => createMcpMiddleware({ ...options, errorMode: 'other' }), TypeError);
  const output = new PassThrough();
  output.resume();
  const stdio = createStdioMiddleware({ ...options, output, errorMode: 'mcp' });
  for (const [frame, code] of [
    ['{invalid', -32700],
    ['{}', -32600],
    [JSON.stringify({ ...request(), method: 'unknown' }), -32601],
    [JSON.stringify({ ...request(), params: {} }), -32602],
  ]) {
    const response = await stdio.processLine(frame);
    assert.equal(response.error.code, code);
    assert.equal(response.result, undefined);
  }
  assert.equal(calls.length, 0);
  assert.deepEqual(await stdio.processLine(JSON.stringify(request())), {
    jsonrpc: '2.0', id: 42, result: { ok: true },
  });
  assert.equal(calls.length, 1);
});

test('core asks retain priority even with a valid provenance confirmation', async () => {
  const { calls, downstream } = sender();
  const url = 'https://accounts.fixture.invalid/';
  const values = { url };
  const middleware = createMcpMiddleware({ config, downstream, context: context({
    state: { login_origins: [url] }, confirmation: approval({ tool: 'view', args: values }),
  }) });
  assertBlocked(await middleware.handleRequest(request('view', values)), calls, 'ask', 'A2');
});

test('expired or mismatched confirmations ask without a downstream call', async () => {
  const cases = [
    [request(), { now: 200 }, '42'],
    [request('distribute', { ...args(), body: 'changed' }), {}, '42'],
    [request(), { principal: 'another' }, '42'],
    [request(), { session: 'another' }, '42'],
    [request('other'), {}, '42'],
    [request('distribute', args(), 'different-rpc-id'), {}, 'different-rpc-id'],
    [request(), { callId: 'different-host-id' }, 'different-host-id'],
  ];
  for (const [message, patch, callId] of cases) {
    const { calls, downstream } = sender();
    const middleware = createMcpMiddleware({
      config, context: { ...external(), confirmation: approval(), ...patch }, downstream,
    });
    const reply = await middleware.handleRequest(message);
    assertBlocked(reply, calls, 'ask', 'CONFIRMATION_INVALID', callId);
    assert.equal(reply.id, message.id);
  }
});

test('an approval bound to the host call ID forwards once across concurrent requests', async () => {
  const { calls, downstream } = sender();
  const callId = 'host-call-id';
  const { state, ...host } = external();
  const middleware = createMcpMiddleware({
    config, downstream, resolveContext: async () => ({
      ...host, effects: state, callId, confirmation: approval({ callId }),
    }),
  });
  const [first, repeat] = await Promise.all([
    middleware.handleRequest(request()), middleware.handleRequest(request()),
  ]);
  assert.equal(first.result.ok, true);
  assert.equal(repeat.error.code, -32003);
  assert.equal(repeat.error.data.rule, 'CONFIRMATION_REPLAY');
  assert.equal(repeat.error.data.callId, callId);
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].message.params.arguments, args());
});

test('the frozen snapshot prevents mutation before and during context resolution', async () => {
  const { calls, downstream } = sender();
  const message = request('distribute', { ...args(), nested: [{ text: 'original' }] });
  const expected = structuredClone(message);
  const middleware = createMcpMiddleware({
    config, downstream, resolveContext: async (checked, toolCall) => {
      assert.equal(toolCall.name, 'distribute');
      assert.strictEqual(toolCall.args, checked.params.arguments);
      assert.equal(Reflect.set(toolCall.args.nested[0], 'text', 'replaced'), false);
      await Promise.resolve();
      assert.deepEqual(checked, expected);
      return { ...external(), confirmation: approval({ args: expected.params.arguments }) };
    },
  });
  const reply = middleware.handleRequest(message);
  message.id = 'changed-id';
  message.params.name = 'other';
  message.params.arguments.nested[0].text = 'mutated';
  message.params.arguments = { body: 'replaced' };
  assert.equal((await reply).result.ok, true);
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].message, expected);
});

test('arguments and other caller-supplied fields cannot supply trusted context', async () => {
  const forged = { ...args(), ...context(), callId: '42', confirmation: approval() };
  const message = request('distribute', forged);
  message.params._meta = { origins: forged.origins };
  message.confirmation = forged.confirmation;
  for (const [host, decision, rule] of [
    [external(), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION'],
    [context({ principal: undefined }), 'deny', 'INVALID_ENVELOPE'],
    [context({ state: {} }), 'deny', 'MISSING_REQUIRED_FACT'],
  ]) {
    const { calls, downstream } = sender();
    const middleware = createMcpMiddleware({ config, context: host, downstream });
    assertBlocked(await middleware.handleRequest(message), calls, decision, rule);
  }
});

test('missing arguments become an empty object', async () => {
  const { calls, downstream } = sender();
  const middleware = createMcpMiddleware({ config, context: context(), downstream });
  const message = request('other');
  delete message.params.arguments;
  assert.equal((await middleware.handleRequest(message)).result.ok, true);
  message.params.arguments = undefined;
  assert.equal((await middleware.handleRequest(message)).result.ok, true);
  assert.deepEqual(calls.map(call => call.message.params.arguments), [{}, {}]);
});

test('tools/call rejects invalid IDs and ignores notifications before context resolution', async () => {
  const { calls, downstream } = sender();
  let resolutions = 0;
  const middleware = createMcpMiddleware({
    config, downstream, resolveContext: () => { resolutions++; return context({ callId: 'host-call-id' }); },
  });
  for (const id of [null, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    assert.deepEqual(await middleware.handleRequest({ ...request(), id }), {
      jsonrpc: '2.0', error: { code: -32600, message: 'Invalid Request' },
    });
  }
  const { id, ...notification } = request();
  assert.equal(await middleware.handleRequest(notification), null);
  assert.equal(resolutions, 0);
  assert.equal(calls.length, 0);
});

test('derived call IDs keep string and numeric request IDs distinct for confirmations', async () => {
  const { calls, downstream } = sender();
  const middleware = createMcpMiddleware({ config, downstream, context: external() });
  const callIds = new Set();
  for (const id of [1, '1', '"1"', '', '\n']) {
    const reply = await middleware.handleRequest(request('distribute', args(), id));
    assert.equal(reply.id, id);
    assert.equal(reply.error.data.rule, 'PROVENANCE_REQUIRES_CONFIRMATION');
    callIds.add(reply.error.data.callId);
  }
  assert.equal(callIds.size, 5);
  assert.equal(calls.length, 0);

  const approved = createMcpMiddleware({ config, downstream, context: context({ confirmation: approval({ callId: '1' }) }) });
  assert.equal((await approved.handleRequest(request('distribute', args(), 1))).result.ok, true);
  assert.equal((await approved.handleRequest(request('distribute', args(), '1'))).error.data.rule, 'CONFIRMATION_INVALID');
  assert.deepEqual(calls.map(call => call.message.id), [1]);
});

test('pass-through is disabled by default and valid notifications have no reply', async () => {
  const { calls, downstream } = sender();
  const listing = { jsonrpc: '2.0', method: 'tools/list' };
  const closed = createMcpMiddleware({ downstream });
  assert.equal((await closed.handleRequest({ ...listing, id: 1 })).error.code, -32601);
  assert.equal(await closed.handleRequest(listing), null);
  assert.equal(await closed.handleRequest({ jsonrpc: '2.0', method: 'tools/call', params: {} }), null);
  assert.equal(calls.length, 0);
  const open = createMcpMiddleware({ downstream, passThroughMethods: ['tools/list'] });
  assert.equal(await open.handleRequest(listing), null);
  assert.deepEqual(calls.map(call => call.message), [listing]);
});

test('strict request and argument validation avoids accessors, proxies and JSON coercion', async () => {
  const { calls, downstream } = sender();
  let traps = 0;
  let resolutions = 0;
  const accessor = { get value() { traps++; return 'fixture'; } };
  const proxy = new Proxy({}, { getPrototypeOf() { traps++; return Object.prototype; } });
  const disguisedArray = Object.setPrototypeOf([], null);
  const cyclic = {};
  cyclic.self = cyclic;
  const middleware = createMcpMiddleware({
    config, downstream, resolveContext: () => { resolutions++; return context(); },
  });
  for (const input of [null, [], disguisedArray, proxy, { ...request(), jsonrpc: '1.0' },
    { ...request(), id: {} }, { ...request(), method: 7 }, { ...request(), get id() { traps++; return 42; } },
  ]) {
    assert.equal((await middleware.handleRequest(input)).error.code, -32600);
  }
  for (const params of [null, [], disguisedArray, proxy, {}, { name: 7 },
    { ...request().params, get arguments() { traps++; return {}; } },
    ...[[], disguisedArray, null, proxy, accessor, cyclic, { value: undefined }, { value: [, 'fixture'] }, { value: Infinity },
      { toJSON() { traps++; return {}; } }, { nested: proxy }, { nested: accessor },
    ].map(values => ({ name: 'distribute', arguments: values })),
  ]) {
    const reply = await middleware.handleRequest({ ...request(), params });
    assert.equal(reply.id, 42);
    assert.equal(reply.error.code, -32602);
  }
  assert.deepEqual({ traps, resolutions, calls: calls.length }, { traps: 0, resolutions: 0, calls: 0 });
});

test('host and downstream failures return generic JSON-RPC errors', async () => {
  const { calls, downstream } = sender();
  const reject = async () => { throw new Error('fixture private diagnostic'); };
  const entries = [
    { resolveContext: reject, downstream },
    { context: context(), downstream: reject },
    { context: context(), downstream: () => undefined },
    { context: context(), downstream: () => null },
    { context: context(), downstream: () => ({ jsonrpc: '2.0', id: '42', result: {} }) },
    { context: context(), downstream: () => ({ jsonrpc: '2.0', id: 42, result: undefined }) },
    { context: context(), downstream: () => ({
      jsonrpc: '2.0', id: 42, result: {}, toJSON: () => ({ jsonrpc: '2.0', id: 43, result: {} }),
    }) },
  ];
  for (const options of entries) {
    const middleware = createMcpMiddleware({ config, ...options });
    assert.deepEqual(await middleware.handleRequest(request()), {
      jsonrpc: '2.0', id: 42, error: { code: -32603, message: 'Internal error' },
    });
  }
  assert.equal(calls.length, 0);
});

test('stdio assembles byte chunks and routes parse errors, methods and confirmed calls', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const replies = [];
  output.on('data', chunk => replies.push(...chunk.toString().trimEnd().split('\n').map(JSON.parse)));
  const { calls, downstream } = sender();
  const values = { ...args(), body: 'UTF-8: café' };
  const firstCall = request('distribute', values);
  let resolution = 0;
  const stdio = createStdioMiddleware({
    config, downstream, input, output, passThroughMethods: ['tools/list', 'tools/call'],
    resolveContext: () => ({
      ...external(), ...(resolution++ > 0 ? { confirmation: approval({ args: values }) } : {}),
    }),
  });
  const done = stdio.start();
  const listing = { jsonrpc: '2.0', id: 1, method: 'tools/list' };
  const blocked = { jsonrpc: '2.0', id: 2, method: 'resources/read' };
  const { id, ...notification } = firstCall;
  const bytes = Buffer.from('\r\n{bad json}\n{}\n' + JSON.stringify(notification) + '\n' +
    JSON.stringify(blocked) + '\n' + JSON.stringify(listing) + '\n' +
    Array.from({ length: 3 }, () => JSON.stringify(firstCall) + '\n').join(''));
  const boundary = bytes.indexOf(Buffer.from('é')) + 1;
  input.write(bytes.subarray(0, 3));
  await setImmediate();
  input.write(bytes.subarray(3, boundary));
  await setImmediate();
  input.end(bytes.subarray(boundary));
  await done;
  assert.deepEqual(replies.map(reply => [reply.id, reply.error?.code, reply.error?.data?.rule]), [
    [undefined, -32700, undefined], [undefined, -32600, undefined], [2, -32601, undefined], [1, undefined, undefined],
    [42, -32001, 'PROVENANCE_REQUIRES_CONFIRMATION'], [42, undefined, undefined], [42, -32003, 'CONFIRMATION_REPLAY'],
  ]);
  assert.deepEqual(calls.map(call => call.message), [listing, firstCall]);
});

test('stdio replies to malformed serialized responses and keeps reading', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const replies = [];
  output.on('data', chunk => replies.push(JSON.parse(chunk.toString())));
  const circular = {};
  circular.self = circular;
  const stdio = createStdioMiddleware({
    config, input, output, passThroughMethods: ['ping'],
    downstream({ id }) {
      if (id === 0) return null;
      if (id === 'missing') return undefined;
      if (id === 'circular') return { jsonrpc: '2.0', id, result: circular };
      if (id === 'omitted') return { toJSON: () => undefined };
      if (id === 'wrong-id') return { jsonrpc: '2.0', id: 6, result: {} };
      if (id === 'no-id') return { jsonrpc: '2.0', result: {} };
      if (id === 'no-result') return { jsonrpc: '2.0', id, result: undefined };
      return { jsonrpc: '2.0', id, result: {} };
    },
  });
  const done = stdio.start();
  const ids = [undefined, 0, 'missing', 'circular', 'omitted', 'wrong-id', 'no-id', 'no-result', 5];
  input.end(ids.map(id => JSON.stringify({ jsonrpc: '2.0', id, method: 'ping' }) + '\n').join(''));
  await done;
  assert.deepEqual(replies, [
    ...ids.slice(1, -1).map(id => ({
      jsonrpc: '2.0', id, error: { code: -32603, message: 'Internal error' },
    })),
    { jsonrpc: '2.0', id: 5, result: {} },
  ]);
});

test('stdio isolates thrown and rejected handlers to the current frame', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const replies = [];
  output.on('data', chunk => replies.push(JSON.parse(chunk.toString())));
  const stdio = createStdioMiddleware({ input, output, middleware: {
    handleRequest({ id }) {
      if (id === 1) throw new Error('sync failure');
      if (id !== 3) return Promise.reject(new Error('async failure'));
      return { jsonrpc: '2.0', id, result: {} };
    },
  } });
  const done = stdio.start();
  input.end([1, 2, undefined, 3].map(id => JSON.stringify({ jsonrpc: '2.0', id, method: 'ping' }) + '\n').join(''));
  await done;
  assert.deepEqual(replies, [
    { jsonrpc: '2.0', id: 1, error: { code: -32603, message: 'Internal error' } },
    { jsonrpc: '2.0', id: 2, error: { code: -32603, message: 'Internal error' } },
    { jsonrpc: '2.0', id: 3, result: {} },
  ]);
});

test('stdio discards oversized frames once and resumes at the next newline', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const replies = [];
  output.on('data', chunk => replies.push(JSON.parse(chunk.toString())));
  const { calls, downstream } = sender();
  const listing = { jsonrpc: '2.0', id: 1, method: 'tools/list' };
  const line = JSON.stringify(listing);
  const stdio = createStdioMiddleware({
    config, downstream, input, output, passThroughMethods: ['tools/list'], maxLineBytes: Buffer.byteLength(line),
  });
  const done = stdio.start();
  input.write(' '.repeat(100));
  input.write(line);
  input.end('\n' + line + '\n');
  await done;
  assert.deepEqual(replies.map(reply => reply.error?.code ?? reply.id), [-32700, 1]);
  assert.deepEqual(calls.map(call => call.message), [listing]);
  assert.equal(await stdio.processLine('   '), null);
  const reply = await stdio.processLine('{invalid');
  assert.equal(reply.error.code, -32700);
  assert.equal(Object.hasOwn(reply, 'id'), false);
  assert.deepEqual(replies.at(-1), reply);
  assert.deepEqual(await stdio.processLine(JSON.stringify({ jsonrpc: '2.0', id: 0 })), {
    jsonrpc: '2.0', id: 0, error: { code: -32600, message: 'Invalid Request' },
  });
});
