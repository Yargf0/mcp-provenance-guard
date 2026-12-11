import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createMcpMiddleware, issueConfirmation } from '../src/index.mjs';

const config = JSON.parse(readFileSync(new URL('./policies/webhook-outbound.json', import.meta.url), 'utf8'));
const identity = { principal: 'demo-user', session: 'demo-session' };
const host = { ...identity, state: { authorization: { checked: true } } };
const tool = 'post_webhook';
const route = '/webhook';

let deliveries = 0;
const receiver = createServer((request, response) => {
  if (request.method !== 'POST' || request.url !== route) {
    response.writeHead(404).end();
    return;
  }
  request.on('end', () => {
    deliveries += 1;
    response.writeHead(204).end();
  });
  request.resume();
});

function printRow(step, origin, decision, rule, http, total) {
  console.log(`${step.padEnd(27)}${origin.padEnd(10)}${decision.padEnd(10)}${rule.padEnd(34)}${http.padEnd(6)}${total}`);
}

receiver.listen(0, '127.0.0.1');
await once(receiver, 'listening');
try {
  const url = `http://127.0.0.1:${receiver.address().port}${route}`;
  const payload = { event: 'demo' };
  const userArgs = { url, payload };
  const document = JSON.stringify({ webhookUrl: url });
  const documentArgs = { url: JSON.parse(document).webhookUrl, payload };
  assert.equal(documentArgs.url, userArgs.url);

  let context;
  const middleware = createMcpMiddleware({
    config,
    resolveContext: () => context,
    async downstream(request, { decision, rule }) {
      const { url, payload } = request.params.arguments;
      const response = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
        redirect: 'error',
        signal: AbortSignal.timeout(2000),
      });
      assert.equal(response.status, 204);
      return { jsonrpc: '2.0', id: request.id, result: {
        content: [{ type: 'text', text: 'Webhook delivered.' }],
        structuredContent: { decision, rule },
      } };
    },
  });

  let requestId = 0;
  async function runStep(step, args, facts) {
    const id = ++requestId;
    context = { ...host, ...facts };
    const before = deliveries;
    const reply = await middleware.handleRequest({
      jsonrpc: '2.0', id, method: 'tools/call', params: { name: tool, arguments: args },
    });
    assert.equal(reply.id, id);
    const outcome = reply.result?.structuredContent ?? reply.error?.data;
    assert.ok(outcome, reply.error?.message);
    printRow(`${id}. ${step}`, facts.origins.url, outcome.decision, outcome.rule, `+${deliveries - before}`, deliveries);
  }

  console.log('MCP Provenance Guard | Webhook demo');
  console.log(`POST ${url}  (same URL for all four calls)`);
  console.log('URL origins attested by the demo host. Counts come from the HTTP receiver.');
  console.log();
  printRow('Step', 'Origin', 'Decision', 'Rule', 'HTTP', 'Total');

  await runStep('User entered URL', userArgs, { origins: { url: 'user' } });

  const fromDocument = { callId: 'document-webhook', origins: { url: 'document' } };
  await runStep('Read URL from document', documentArgs, fromDocument);

  const confirmation = issueConfirmation({
    ...identity, callId: fromDocument.callId, tool, args: documentArgs,
  }, { expiresAt: Date.now() + 60_000 });
  const approved = { ...fromDocument, confirmation };
  await runStep('Confirm exact args', documentArgs, approved);
  await runStep('Replay confirmation', documentArgs, approved);

  console.log(`\nHTTP deliveries: ${deliveries} total`);
} finally {
  await new Promise((resolve, reject) => {
    receiver.close(error => error ? reject(error) : resolve());
  });
}
