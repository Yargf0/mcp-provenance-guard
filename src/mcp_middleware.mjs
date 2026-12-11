import { finished } from 'node:stream';
import { createGuard } from './guard.mjs';
import { jsonSnapshot, plain } from './json_data.mjs';
import { callIdFromRequestId, readStdioFrames, validRequestId } from './mcp_frames.mjs';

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

function parseResponse(frame, requestId) {
  const response = JSON.parse(frame);
  if (!plainRecord(response) || response.id !== requestId ||
      (!Object.hasOwn(response, 'result') && !Object.hasOwn(response, 'error'))) {
    throw new TypeError('Expected a matching JSON-RPC response');
  }
  return response;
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
  contextErrorContext, recordDecision,
} = {}) {
  if (typeof guard?.checkToolCall !== 'function' || typeof downstream !== 'function' ||
      typeof resolveContext !== 'function' || !Array.isArray(passThroughMethods) ||
      (recordDecision !== undefined && typeof recordDecision !== 'function') ||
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
      const envelope = { tool: name, args };
      const setContext = host => {
        for (const key of contextFields) {
          if (host != null && Object.hasOwn(host, key)) {
            const value = host[key];
            if (value !== undefined) envelope[key] = value;
          }
        }
      };
      let host, contextFailure;
      try {
        host = await resolveContext(request, Object.freeze({ name, args }));
        setContext(host);
      } catch (error) {
        if (contextErrorContext === undefined) throw error;
        for (const key of contextFields) delete envelope[key];
        setContext(contextErrorContext);
        contextFailure = { decision: 'deny', rule: 'CONTEXT_UNAVAILABLE', reason: 'Host context is unavailable.' };
      }
      if (!Object.hasOwn(envelope, 'callId')) {
        envelope.callId = callIdFromRequestId(id);
      }
      let result = contextFailure ?? guard.checkToolCall(envelope, host);
      if (recordDecision) {
        try {
          await recordDecision(envelope, result);
        } catch {
          result = { decision: 'deny', rule: 'AUDIT_UNAVAILABLE', reason: 'The audit log is unavailable.' };
        }
      }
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

/** Read newline-delimited UTF-8 frames until input ends. */
export function createStdioMiddleware({
  input = process.stdin, output = process.stdout, maxLineBytes = 1024 * 1024,
  middleware, concurrency = 1, outputSignal, onFatal, ...options
} = {}) {
  const handler = middleware ?? createMcpMiddleware(options);
  if (!Number.isSafeInteger(maxLineBytes) || maxLineBytes < 1) throw new TypeError('Invalid maxLineBytes');
  if (!Number.isSafeInteger(concurrency) || concurrency < 1) throw new TypeError('Invalid concurrency');
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  let running;
  let writing = Promise.resolve();
  let pendingWrites = 0;
  const maxPendingWrites = concurrency * 4;
  const writeDrainWaiters = [];
  const wakeWriteWaiters = () => {
    while (writeDrainWaiters.length) writeDrainWaiters.shift()();
  };

  async function writeResponse(response, requestId) {
    if (outputSignal?.aborted || (response == null && requestId === undefined)) return null;
    let frame;
    try {
      frame = JSON.stringify(response);
      response = parseResponse(frame, requestId);
    } catch {
      response = rpcError(-32603, 'Internal error', requestId);
      frame = JSON.stringify(response);
    }
    pendingWrites++;
    const written = writing.then(() => new Promise((resolve, reject) => {
      if (outputSignal?.aborted) {
        resolve();
        return;
      }
      let writePending = true;
      let lateGuardAttached = false;
      const ignoreLateError = () => {};
      const onClose = () => setImmediate(detachLateGuard);
      const detachLateGuard = () => {
        if (lateGuardAttached) {
          lateGuardAttached = false;
          output.off('error', ignoreLateError);
          output.off('close', onClose);
        }
      };
      const attachLateGuard = () => {
        if (!lateGuardAttached) {
          lateGuardAttached = true;
          output.on('error', ignoreLateError);
          output.once('close', onClose);
        }
      };
      const settle = error => {
        cleanup();
        outputSignal?.removeEventListener('abort', onAbort);
        if (error) reject(error);
        else resolve();
      };
      const onAbort = () => {
        if (writePending) attachLateGuard();
        settle();
      };
      const cleanup = finished(output, { readable: false }, error => settle(error));
      outputSignal?.addEventListener('abort', onAbort, { once: true });
      output.write(frame + '\n', error => {
        writePending = false;
        if (error) attachLateGuard();
        setImmediate(detachLateGuard);
        if (error && !outputSignal?.aborted) settle(error);
        else settle();
      });
    }));
    writing = written.catch(() => {});
    try {
      await written;
      return response;
    } finally {
      pendingWrites--;
      if (pendingWrites < maxPendingWrites) wakeWriteWaiters();
    }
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
    const frames = readStdioFrames(input, maxLineBytes);
    const handle = ({ line }) => line === null ? writeResponse(rpcError(-32700, 'Parse error')) : processLine(line);
    if (concurrency === 1) {
      for await (const frame of frames) await handle(frame);
      return;
    }
    const maxQueue = concurrency * 4;
    let busy = 0;
    let firstError;
    let fatalReject = null;
    const active = new Set();
    const queued = [];
    const pendingIds = new Set();
    const parseFrameMeta = line => {
      if (line === null) return {};
      try {
        const text = typeof line === 'string' ? line : decoder.decode(line);
        if (/^[\t\r ]*$/.test(text)) return {};
        const parsed = JSON.parse(text);
        if (parsed?.jsonrpc === '2.0' && parsed?.method === 'notifications/cancelled' && parsed?.id === undefined) {
          return { cancelId: parsed.params?.requestId };
        }
        if (parsed?.jsonrpc === '2.0' && typeof parsed.method === 'string' &&
            validRequestId(parsed.id, parsed.method)) {
          return { requestId: parsed.id };
        }
        return {};
      } catch {
        return {};
      }
    };
    const triggerError = error => {
      if (firstError) return;
      firstError = error;
      const reject = fatalReject;
      fatalReject = null;
      reject?.(error);
      wakeWriteWaiters();
      onFatal?.(error);
    };
    function runTask(item, counted) {
      const execute = item.cancelled
        ? writeResponse(rpcError(-32800, 'Request cancelled.', item.requestId), item.requestId)
        : item.duplicateRejected
          ? writeResponse(rpcError(-32600, 'Duplicate in-flight request id.', item.requestId), item.requestId)
          : item.busyRejected
            ? (item.requestId === undefined
              ? Promise.resolve(null)
              : writeResponse(rpcError(-32000, 'Downstream MCP server is busy.', item.requestId), item.requestId))
            : handle(item.frame);
      const task = execute.catch(triggerError).finally(() => {
        if (item.ownsId) pendingIds.delete(item.requestId);
        if (counted) {
          const next = queued.shift();
          if (next && !firstError) runTask(next, true);
          else busy--;
        }
        active.delete(task);
      });
      active.add(task);
    }
    const iterator = frames[Symbol.asyncIterator]();
    const nextStep = () => new Promise((resolve, reject) => {
      if (firstError) return reject(firstError);
      fatalReject = reject;
      iterator.next().then(
        step => { fatalReject = null; resolve(step); },
        error => { fatalReject = null; reject(error); },
      );
    });
    outputSignal?.addEventListener('abort', wakeWriteWaiters, { once: true });
    try {
      while (!firstError) {
        while (pendingWrites >= maxPendingWrites && !firstError && !outputSignal?.aborted) {
          await new Promise(resolve => writeDrainWaiters.push(resolve));
        }
        if (firstError) break;
        const step = await nextStep();
        if (step.done) break;
        const frame = step.value;
        const meta = parseFrameMeta(frame.line);
        if (Object.hasOwn(meta, 'cancelId')) {
          const queuedMatch = meta.cancelId !== undefined && queued.find(item => item.requestId === meta.cancelId);
          if (queuedMatch) queuedMatch.cancelled = true;
          else runTask({ frame }, false);
          continue;
        }
        const hasId = meta.requestId !== undefined;
        if (hasId && pendingIds.has(meta.requestId)) {
          runTask({ frame, requestId: meta.requestId, duplicateRejected: true }, false);
          continue;
        }
        const item = {
          frame, requestId: meta.requestId, ownsId: hasId,
          cancelled: false, busyRejected: false, duplicateRejected: false,
        };
        if (hasId) pendingIds.add(meta.requestId);
        if (busy < concurrency) {
          busy++;
          runTask(item, true);
        } else if (queued.length < maxQueue) {
          queued.push(item);
        } else {
          item.busyRejected = true;
          runTask(item, false);
        }
      }
    } finally {
      outputSignal?.removeEventListener('abort', wakeWriteWaiters);
      iterator.return?.().catch(() => {});
      while (active.size > 0) await Promise.all([...active]);
    }
    if (firstError) throw firstError;
  }

  return Object.freeze({ processLine, start: () => (running ??= readFrames()) });
}
