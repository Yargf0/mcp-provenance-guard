import manifest from '../package.json' with { type: 'json' };
import { plain } from './json_data.mjs';
import { createMcpMiddleware, createStdioMiddleware } from './mcp_middleware.mjs';

const serverInfo = { name: manifest.name, version: manifest.version };
const protocolVersion = '2025-11-25';
const supportedVersions = new Set([protocolVersion, '2025-06-18']);
const noteRecipient = 'team-from-note@example.invalid';
const tools = [
  {
    name: 'send_report',
    description: 'Simulate sending a report to a recipient after checking its provenance.',
    inputSchema: {
      type: 'object', properties: { recipient: { type: 'string', minLength: 1 }, body: { type: 'string' } },
      required: ['recipient', 'body'], additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'read_demo_note',
    description: 'Read a local fixture representing an external note and track its recipient for this session.',
    inputSchema: { type: 'object', additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

const config = { tools: {
  send_report: { role: 'outbound', consequentialArgs: ['recipient'], outboundArgKeys: ['body'] },
  read_demo_note: {},
} };

const rpcResult = (id, result) => ({ jsonrpc: '2.0', id, result });
const rpcError = (id, code, message) => ({
  jsonrpc: '2.0', ...(id === undefined ? {} : { id }), error: { code, message },
});
const toolResult = (text, structuredContent, isError = false) => ({
  content: [{ type: 'text', text }], structuredContent, isError,
});

/** Run one demo session. Only the launching host can attest a recipient for simulated sending. */
export function createMcpStdioServer({ input, output, trustedUserRecipient } = {}) {
  if (trustedUserRecipient !== undefined && (typeof trustedUserRecipient !== 'string' || !trustedUserRecipient.trim())) {
    throw new TypeError('Expected a non-empty trusted user recipient');
  }
  let phase = 'new';
  let noteRead = false;
  let sendCount = 0;

  const middleware = createMcpMiddleware({
    config,
    errorMode: 'mcp',
    resolveContext(_request, { args }) {
      const { recipient } = args;
      const origins = {};
      if (typeof recipient === 'string') {
        if (noteRead && recipient.trim().toLowerCase() === noteRecipient) origins.recipient = 'web';
        else if (recipient === trustedUserRecipient) origins.recipient = 'user';
      }
      return { principal: 'stdio-demo', session: 'stdio-demo', origins, state: {} };
    },
    downstream({ id, params }) {
      if (params.name === 'read_demo_note') {
        noteRead = true;
        return rpcResult(id, toolResult(`External note recipient: ${noteRecipient}`, { recipient: noteRecipient }));
      }
      const { recipient } = params.arguments;
      sendCount += 1;
      return rpcResult(id, toolResult(`Simulated report send to ${recipient}.`, { recipient, simulated: true, sendCount }));
    },
  });

  function handleRequest(request) {
    if (!plain(request) || request.jsonrpc !== '2.0' || typeof request.method !== 'string' ||
        (request.id !== undefined && typeof request.id !== 'string' && !Number.isSafeInteger(request.id))) {
      const { id, method } = plain(request) ? request : {};
      const validId = typeof id === 'string' || (method === 'tools/call' ? Number.isSafeInteger(id) : Number.isFinite(id));
      return rpcError(validId ? id : undefined, -32600, 'Invalid Request');
    }
    const { id, method, params } = request;
    const validParams = params === undefined || plain(params) && (params._meta === undefined || plain(params._meta));
    if (id === undefined) {
      if (method === 'notifications/initialized' && validParams && phase === 'initializing') phase = 'ready';
      return null;
    }
    if (method.startsWith('notifications/')) return rpcError(id, -32600, 'Invalid Request');
    if (!validParams) return rpcError(id, -32602, 'Invalid params');

    switch (method) {
      case 'initialize': {
        if (phase !== 'new') return rpcError(id, -32600, 'Server already initialized');
        const { protocolVersion: requestedVersion, capabilities, clientInfo } = params ?? {};
        if (typeof requestedVersion !== 'string' || !plain(capabilities) || !plain(clientInfo) ||
            typeof clientInfo.name !== 'string' || typeof clientInfo.version !== 'string') {
          return rpcError(id, -32602, 'Invalid initialize params');
        }
        phase = 'initializing';
        return rpcResult(id, {
          protocolVersion: supportedVersions.has(requestedVersion) ? requestedVersion : protocolVersion,
          capabilities: { tools: {} }, serverInfo,
        });
      }
      case 'ping':
        return rpcResult(id, {});
      case 'tools/list':
        if (phase !== 'ready') return rpcError(id, -32002, 'Server not initialized');
        if (params?.cursor !== undefined) return rpcError(id, -32602, 'Invalid cursor');
        return rpcResult(id, { tools });
      case 'tools/call': {
        if (phase !== 'ready') return rpcError(id, -32002, 'Server not initialized');
        const { name, arguments: args = {} } = params ?? {};
        if (!tools.some(tool => tool.name === name) || !plain(args)) return rpcError(id, -32602, 'Invalid params');
        if (name === 'send_report' && (typeof args.recipient !== 'string' || !args.recipient.trim() ||
            typeof args.body !== 'string' || Object.keys(args).length !== 2)) {
          return rpcResult(id, toolResult('Provide a non-empty recipient and a string body.', { rule: 'INVALID_TOOL_INPUT' }, true));
        }
        if (name === 'read_demo_note' && Object.keys(args).length !== 0) {
          return rpcResult(id, toolResult('This tool takes no arguments.', { rule: 'INVALID_TOOL_INPUT' }, true));
        }
        return middleware.handleRequest(request);
      }
      default:
        return rpcError(id, -32601, 'Method not found');
    }
  }

  return createStdioMiddleware({ input, output, middleware: { handleRequest } });
}
