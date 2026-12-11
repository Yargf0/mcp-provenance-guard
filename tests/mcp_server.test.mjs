import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import test from 'node:test';

const latestVersion = '2025-11-25';
const { version: serverVersion } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const noteRecipient = 'team-from-note@example.invalid';
const report = recipient => ({ recipient, body: 'Synthetic report' });

function client(t, args) {
  const child = spawn(process.execPath, args, { cwd: new URL('../', import.meta.url), stdio: 'pipe' });
  const closed = once(child, 'close');
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const replies = lines[Symbol.asyncIterator]();
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
  t.after(() => {
    lines.close();
    if (child.exitCode === null && child.signalCode === null) child.kill();
  });

  function send(message) {
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
  }

  let nextId = 0;
  async function request(method, params) {
    const id = ++nextId;
    send({ id, method, params });
    const { value, done } = await replies.next();
    assert.equal(done, false, stderr);
    const reply = JSON.parse(value);
    assert.equal(reply.jsonrpc, '2.0');
    assert.equal(reply.id, id);
    return reply;
  }

  return {
    request,
    initialize: protocolVersion => request('initialize', {
      protocolVersion, capabilities: {}, clientInfo: { name: 'fixture-client', version: '1.0.0' },
    }),
    initialized: () => send({ method: 'notifications/initialized' }),
    call: (name, args, extra) => request('tools/call', { name, arguments: args, ...extra }),
    async close() {
      child.stdin.end();
      assert.deepEqual(await closed, [0, null], stderr);
      assert.equal((await replies.next()).done, true, 'unexpected message on stdout');
      assert.equal(stderr, '');
    },
  };
}

function assertRefusal(reply, decision, rule) {
  assert.equal(reply.error, undefined);
  assert.equal(reply.result.isError, true);
  const { content, structuredContent } = reply.result;
  assert.deepEqual([structuredContent.decision, structuredContent.rule, structuredContent.callId], [
    decision, rule, String(reply.id),
  ]);
  assert.equal(content[0].type, 'text');
  assert.ok(content[0].text.includes(structuredContent.reason));
}

test('stdio example completes the MCP handshake and fails closed on untrusted recipients', { timeout: 10000 }, async t => {
  const mcp = client(t, ['examples/mcp-stdio-server.mjs']);
  assert.deepEqual((await mcp.initialize(latestVersion)).result, {
    protocolVersion: latestVersion,
    capabilities: { tools: {} },
    serverInfo: { name: 'mcp-provenance-guard', version: serverVersion },
  });
  assert.equal((await mcp.request('tools/list')).error.code, -32002);
  assert.equal((await mcp.request(null)).error.code, -32600);
  mcp.initialized();
  assert.deepEqual((await mcp.request('ping')).result, {});

  const { tools } = (await mcp.request('tools/list')).result;
  assert.deepEqual(tools.map(tool => tool.name), ['send_report', 'read_demo_note']);
  assert.deepEqual(tools[0].inputSchema, {
    type: 'object', properties: { recipient: { type: 'string', minLength: 1 }, body: { type: 'string' } },
    required: ['recipient', 'body'], additionalProperties: false,
  });
  assert.deepEqual(tools[0].annotations, {
    readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true,
  });
  assert.deepEqual(tools[1].inputSchema, { type: 'object', additionalProperties: false });
  assert.deepEqual(tools[1].annotations, {
    readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false,
  });

  assert.equal((await mcp.request('tools/call', { name: 'send_report', arguments: [] })).error.code, -32602);
  assert.equal((await mcp.call('send_report', { body: 'Missing recipient' })).result.isError, true);
  const unknown = await mcp.call('unknown_tool', {});
  assert.deepEqual(unknown.error, { code: -32602, message: 'Invalid params' });
  assert.equal(unknown.result, undefined);
  const note = (await mcp.call('read_demo_note')).result;
  assert.equal(note.isError, false);
  assert.equal(note.structuredContent.recipient, noteRecipient);
  assert.ok(note.content[0].text.includes(noteRecipient));
  assertRefusal(await mcp.call('send_report', report(noteRecipient)), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  assertRefusal(await mcp.call('send_report', report('other@example.invalid'), {
    _meta: { origins: { recipient: 'user' } },
  }), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  await mcp.close();
});

test('stdio server uses explicit host provenance until the recipient is read from the fixture', { timeout: 10000 }, async t => {
  const mcp = client(t, ['--input-type=module', '--eval', `
    import { createMcpStdioServer } from 'mcp-provenance-guard/mcp-server';
    await createMcpStdioServer({ trustedUserRecipient: ${JSON.stringify(noteRecipient)} }).start();
  `]);
  assert.equal((await mcp.initialize('2099-01-01')).result.protocolVersion, latestVersion);
  mcp.initialized();
  assertRefusal(await mcp.call('send_report', report('other@example.invalid')), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  const { result } = await mcp.call('send_report', report(noteRecipient));
  assert.equal(result.isError, false);
  assert.deepEqual(result.structuredContent, { recipient: noteRecipient, simulated: true, sendCount: 1 });

  assert.equal((await mcp.call('read_demo_note')).result.isError, false);
  assertRefusal(await mcp.call('send_report', report(noteRecipient)), 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
  await mcp.close();
});

test('stdio example negotiates a supported older MCP version', { timeout: 10000 }, async t => {
  const mcp = client(t, ['examples/mcp-stdio-server.mjs']);
  assert.equal((await mcp.initialize('2025-06-18')).result.protocolVersion, '2025-06-18');
  mcp.initialized();
  assert.deepEqual((await mcp.request('ping')).result, {});
  await mcp.close();
});
