import { finished } from 'node:stream';
import { createGuard } from './guard.mjs';
import { jsonSnapshot, plain } from './json_data.mjs';

const freeze = { freeze: true };
const contextFields = [
  'principal', 'session', 'origins', 'state', 'effects', 'confirmation', 'now', 'callId',
  'cwd', 'outbound_text', 'resolved_paths',
];
const plainRecord = value => plain(value) && !Array.isArray(value);

const rpcError = (code, message, id, data) => ({
  jsonrpc: '2.0', ...(id === undefined ? {} : { id }),
  error: data === undefined ? { code, message } : { code, message, data },
});

function validRequestId(id, method) {
  return typeof id === 'string' || (method === 'tools/call' ? Number.isSafeInteger(id) : Number.isFinite(id));
}

function parseResponse(frame, requestId) {
  const response = JSON.parse(frame);
  if (!plainRecord(response) || response.id !== requestId ||
      (!Object.hasOwn(response, 'result') && !Object.hasOwn(response, 'error'))) {
    throw new TypeError('Expected a matching JSON-RPC response');
  }
  return response;
}

function callIdFromRequestId(id) {
  if (typeof id === 'number') return String(id);
  // Reserve leading quotes for encoded strings and keep numeric IDs in decimal form.
  if (!id.trim() || id.startsWith('"') || /^-?\d+$/.test(id) || /[\x00-\x1f]/.test(id)) return JSON.stringify(id);
  return id;
}

function recordFields(value) {
  if (!plainRecord(value)) throw new TypeError('Expected a plain object');
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const fields = Object.create(null);
  for (const key of Reflect.ownKeys(descriptors)) {
    const descriptor = descriptors[key];
    if (typeof key !== 'string' || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) {
      throw new TypeError('Expected own JSON data properties');
    }
    fields[key] = descriptor.value;
  }
  return fields;
}

/** Authorize tools/call against facts supplied by the host. */
export function createMcpMiddleware({
  config, guardOptions, guard = createGuard(config, guardOptions), downstream,
  context, resolveContext = () => context, passThroughMethods = [], errorMode = 'rpc',
} = {}) {
  if (typeof guard?.checkToolCall !== 'function' || typeof downstream !== 'function' ||
      typeof resolveContext !== 'function' || !Array.isArray(passThroughMethods) ||
      (errorMode !== 'rpc' && errorMode !== 'mcp')) {
    throw new TypeError('Invalid MCP middleware options');
  }
  const allowedMethods = new Set(passThroughMethods);
  if ([...allowedMethods].some(method => typeof method !== 'string')) {
    throw new TypeError('Expected method names');
  }

  async function forward(request, meta) {
    const response = await downstream(request, meta);
    if (request.id === undefined) return null;
    return parseResponse(JSON.stringify(response), request.id);
  }

  async function handleRequest(rawRequest) {
    let header, id, method, params;
    try {
      const { jsonrpc, id: requestId, method: requestMethod, params: rawParams, ...extra } = recordFields(rawRequest);
      id = validRequestId(requestId, requestMethod) ? requestId : undefined;
      if (jsonrpc !== '2.0' || typeof requestMethod !== 'string' ||
          (requestId !== undefined && id === undefined)) {
        return rpcError(-32600, 'Invalid Request', id);
      }
      method = requestMethod;
      if (method === 'tools/call' && id === undefined) return null;
      params = rawParams;
      header = { ...jsonSnapshot(extra, freeze), jsonrpc, method, ...(id === undefined ? {} : { id }) };
    } catch {
      return rpcError(-32600, 'Invalid Request', id);
    }

    const replyError = (code, message, data) => id === undefined ? null : rpcError(code, message, id, data);
    const toolMethod = method === 'tools/call';
    if (!toolMethod && !allowedMethods.has(method)) return replyError(-32601, 'Method not found');

    try {
      if (toolMethod) {
        const { name, arguments: rawArgs, ...extra } = recordFields(params);
        if (typeof name !== 'string' || rawArgs !== undefined && !plainRecord(rawArgs)) {
          return replyError(-32602, 'Invalid params');
        }
        const args = jsonSnapshot(rawArgs ?? {}, freeze);
        header.params = Object.freeze({ ...jsonSnapshot(extra, freeze), name, arguments: args });
      } else if (params !== undefined) {
        if (!plain(params) && !Array.isArray(params)) return replyError(-32602, 'Invalid params');
        header.params = jsonSnapshot(params, freeze);
      }
    } catch {
      return replyError(-32602, 'Invalid params');
    }
    const request = Object.freeze(header);

    try {
      if (!toolMethod) return await forward(request, {});
      const { name, arguments: args } = request.params;
      const host = await resolveContext(request, Object.freeze({ name, args }));
      const envelope = { tool: name, args };
      for (const key of contextFields) {
        if (host != null && Object.hasOwn(host, key)) {
          const value = host[key];
          if (value !== undefined) envelope[key] = value;
        }
      }
      if (!Object.hasOwn(envelope, 'callId')) {
        envelope.callId = callIdFromRequestId(id);
      }
      const result = guard.checkToolCall(envelope);
      const { decision, rule, reason, fix } = result;
      const callId = typeof envelope.callId === 'string' ? envelope.callId : null;
      const data = { decision, rule, reason, ...(fix ? { fix } : {}), callId };
      if (decision === 'allow') return await forward(request, data);
      if (decision === 'ask' || decision === 'deny') {
        const message = decision === 'ask' ? 'Confirmation required' : 'Tool call denied';
        if (errorMode === 'rpc') return replyError(decision === 'ask' ? -32001 : -32003, message, data);
        return { jsonrpc: '2.0', id, result: {
          content: [{ type: 'text', text: `${message}. ${reason}` }], structuredContent: data, isError: true,
        } };
      }
      return replyError(-32603, 'Internal error');
    } catch {
      return replyError(-32603, 'Internal error');
    }
  }

  return Object.freeze({ handleRequest });
}

/** Read newline-delimited UTF-8 frames sequentially until input ends. */
export function createStdioMiddleware({
  input = process.stdin, output = process.stdout, maxLineBytes = 1024 * 1024,
  middleware, ...options
} = {}) {
  const handler = middleware ?? createMcpMiddleware(options);
  if (!Number.isSafeInteger(maxLineBytes) || maxLineBytes < 1) throw new TypeError('Invalid maxLineBytes');
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  let running;

  async function writeResponse(response, requestId) {
    if (response == null && requestId === undefined) return null;
    let frame;
    try {
      frame = JSON.stringify(response);
      response = parseResponse(frame, requestId);
    } catch {
      response = rpcError(-32603, 'Internal error', requestId);
      frame = JSON.stringify(response);
    }
    await new Promise((resolve, reject) => {
      const cleanup = finished(output, { readable: false }, error => {
        cleanup();
        if (error) reject(error);
      });
      output.write(frame + '\n', error => {
        if (error) reject(error);
        else {
          cleanup();
          resolve();
        }
      });
    });
    return response;
  }

  async function processLine(line) {
    let request;
    try {
      const length = typeof line === 'string' ? Buffer.byteLength(line) : line.byteLength;
      if (length > maxLineBytes) throw new RangeError('Frame too long');
      const text = typeof line === 'string' ? line : decoder.decode(line);
      if (/^[\t\r ]*$/.test(text)) return null;
      request = JSON.parse(text);
    } catch {
      return writeResponse(rpcError(-32700, 'Parse error'));
    }
    if (request?.jsonrpc === '2.0' && request.method === 'tools/call' && request.id === undefined) return null;
    const requestId = validRequestId(request?.id, request?.method) ? request.id : undefined;
    let response;
    try {
      response = await handler.handleRequest(request);
    } catch {
      if (requestId === undefined) return null;
      response = rpcError(-32603, 'Internal error', requestId);
    }
    return writeResponse(response, requestId);
  }

  async function readFrames() {
    const line = Buffer.allocUnsafe(maxLineBytes);
    let length = 0;
    let oversized = false;
    const flush = async () => {
      if (oversized) await writeResponse(rpcError(-32700, 'Parse error'));
      else if (length > 0) await processLine(line.subarray(0, length));
      length = 0;
      oversized = false;
    };
    for await (const chunk of input) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      let start = 0;
      while (start < bytes.length) {
        const newline = bytes.indexOf(0x0a, start);
        const end = newline === -1 ? bytes.length : newline;
        if (end - start > maxLineBytes - length) oversized = true;
        if (!oversized) {
          bytes.copy(line, length, start, end);
          length += end - start;
        }
        if (newline === -1) break;
        await flush();
        start = newline + 1;
      }
    }
    await flush();
  }

  return Object.freeze({ processLine, start: () => (running ??= readFrames()) });
}
