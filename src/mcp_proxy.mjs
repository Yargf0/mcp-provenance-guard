import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { PassThrough, Readable, Transform, Writable } from 'node:stream';
import { argAllowlistMode } from './arg_allowlist.mjs';
import { approvalStorePaths, assertApprovalPathsDisjoint, resolveApprovalStore } from './approval_store.mjs';
import { createAuditLog, hashArgs, redactMetadata, sanitizeDiagnosticText } from './audit_log.mjs';
import { callDigest, confirmationUseKey, createGuard } from './guard.mjs';
import { createHostConfig } from './host_config.mjs';
import { canonicalJson, jsonSnapshot, plain } from './json_data.mjs';
import { callIdFromRequestId, readStdioFrames, validRequestId } from './mcp_frames.mjs';
import { createMcpMiddleware, createStdioMiddleware } from './mcp_middleware.mjs';
import { assertAuditPathsDisjoint, taintStorePaths } from './mcp_paths.mjs';
import { localLinks, localPath } from './path_guard.mjs';
import { loadTaintFileStore, taintFileScopeKnown } from './taint_store.mjs';

export const DEFAULT_PASSTHROUGH_METHODS = Object.freeze([
  'initialize', 'notifications/initialized', 'ping', 'tools/list', 'resources/list',
  'resources/templates/list', 'resources/read', 'prompts/list', 'prompts/get', 'logging/setLevel',
  'notifications/cancelled', 'notifications/progress',
]);

const noContext = Object.freeze({ principal: 'stdio-proxy', session: 'stdio-proxy', origins: null, state: Object.freeze({}) });
const missingProvenance = Symbol('missing provenance');
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const concurrency = 16;
const maxDiagnosticLineBytes = 1024 * 1024;
const unavailable = { code: -32000, message: 'Downstream MCP server is unavailable.' };
const spawnFailed = { code: -32603, message: 'Downstream MCP server could not be started.' };
const invalidResponse = { code: -32603, message: 'Invalid downstream MCP response.' };
const timedOut = { code: -32000, message: 'Downstream MCP server timed out.' };
const cancelledRequest = { code: -32800, message: 'Request cancelled.' };
const duplicateId = { code: -32600, message: 'Duplicate in-flight request id.' };
const rpcError = (id, error) => ({ jsonrpc: '2.0', id, error });
const positiveInt = value => Number.isSafeInteger(value) && value > 0;
const string = value => typeof value === 'string' && !value.includes('\0');
const nonempty = value => string(value) && value.trim().length > 0;
const identifier = value => nonempty(value) && !/[\x00-\x1f]/.test(value);
const stringList = (value, check) => Array.isArray(value) && Array.from(value).every(check);
const own = (object, key) => object != null && Object.hasOwn(object, key) ? object[key] : undefined;
const hasProvenance = layer => ['origins', 'state', 'effects', 'confirmation', 'cwd', 'outbound_text', 'resolved_paths']
  .some(key => own(layer, key) !== undefined);
const digestString = value => typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value);
const validConfirmation = value => plain(value) && (value.status === 'denied' || (
  value.status === 'approved' && Number.isSafeInteger(value.expiresAt) && value.expiresAt >= 0 &&
  (value.digest === undefined || digestString(value.digest)) && (
    digestString(value.digest) || (
      plain(value.args) && identifier(value.principal) && identifier(value.tool) &&
      identifier(value.session ?? value.sessionId ?? value.session_id) &&
      identifier(value.callId ?? value.call_id)
    )
  )
));

function checkedPath(value, label) {
  const path = localPath(value);
  if (!path || !localLinks(path)) {
    throw Object.assign(new TypeError(`${label} must use a local path.`), { code: 'INVALID_PATH' });
  }
  return path;
}

function readHostFile(path, label) {
  checkedPath(path, label);
  let bytes;
  try {
    if (!statSync(path).isFile()) throw new TypeError('Expected a regular file');
    bytes = readFileSync(path);
  } catch {
    throw Object.assign(new Error(`Could not read ${label}.`), { code: 'READ_ERROR' });
  }
  try {
    return JSON.parse(decoder.decode(bytes));
  } catch {
    throw Object.assign(new Error(`Expected UTF-8 JSON in ${label}.`), { code: 'INVALID_JSON' });
  }
}

function validContext(value) {
  return plain(value) &&
    ['principal', 'session', 'callId'].every(key => value[key] === undefined || identifier(value[key])) &&
    (value.session === undefined || value.session.length <= 200) &&
    (value.now === undefined || Number.isSafeInteger(value.now) && value.now >= 0) &&
    ['state', 'effects'].every(key => value[key] === undefined || plain(value[key])) &&
    (value.origins === undefined || value.origins === null || plain(value.origins) &&
      Object.values(value.origins).every(origin => origin === null || identifier(origin) || plain(origin))) &&
    (value.confirmation === undefined || validConfirmation(value.confirmation));
}

function readContext(path) {
  if (!path) return {};
  const file = readHostFile(path, '--context file');
  if (!validContext(file) || !['byTool', 'byCallId'].every(key => file[key] === undefined ||
      plain(file[key]) && Object.values(file[key]).every(validContext))) {
    throw Object.assign(new TypeError('Invalid host context file.'), { code: 'INVALID_CONTEXT' });
  }
  return file;
}

function readApprovals(path) {
  if (!path) return [];
  const file = readHostFile(path, '--approvals file');
  const items = file?.approvals ?? file;
  if (validConfirmation(file)) return [file];
  if (plain(file) && Object.hasOwn(file, 'confirmation')) {
    if (validConfirmation(file.confirmation)) return [file.confirmation];
  } else if (Array.isArray(items) && items.every(validConfirmation)) {
    return items;
  } else if (plain(items) && Object.values(items).every(validConfirmation)) {
    return Object.entries(items).map(([key, item]) => {
      // Older keyed files can bind bare denials through the key alone.
      if (item.status !== 'denied' || item.digest !== undefined || item.callId != null || item.call_id != null) return item;
      return { ...item, callId: key, ...(digestString(key) ? { digest: key } : {}) };
    });
  }
  throw Object.assign(new TypeError('Invalid host approvals file.'), { code: 'INVALID_APPROVALS' });
}

function applyContext(host, layer) {
  if (!layer) return;
  for (const key of ['principal', 'session', 'origins', 'now', 'confirmation']) {
    if (Object.hasOwn(layer, key)) host[key] = layer[key];
  }
  if (layer.state !== undefined || layer.effects !== undefined) host.state = layer.state ?? layer.effects;
}

function matchesCall(layer, host, callId, name, args) {
  if (layer.tool !== name || (layer.argsDigest === undefined && layer.args === undefined)) return false;
  if (layer.args !== undefined && (!plain(layer.args) ||
      canonicalJson(jsonSnapshot(layer.args)) !== canonicalJson(args))) return false;
  if (layer.argsDigest === undefined) return true;
  const principal = layer.principal ?? host.principal;
  const session = layer.session ?? host.session;
  return layer.argsDigest === callDigest({ principal, session, callId, tool: name, args });
}

function applyUnboundContext(host, layer) {
  if (layer.origins === null) host.origins = null;
  else if (layer.origins !== undefined) {
    const origins = Object.entries(layer.origins).filter(([key, origin]) => {
      const previous = own(host.origins, key);
      if (plain(previous) && (Object.hasOwn(previous, 'path') || Object.hasOwn(previous, 'sha256'))) return false;
      return origin !== 'user' && origin?.kind !== 'user';
    });
    if (origins.length) host.origins = { ...host.origins, ...Object.fromEntries(origins) };
  }
  if (layer.confirmation !== undefined && host.confirmation?.status !== 'denied') host.confirmation = layer.confirmation;
}

/** Re-read host-owned context and confirmations for each tool call. */
export function loadHostContextProvider({ contextPath, approvalsPath, now = Date.now } = {}) {
  const contextFile = contextPath === undefined ? undefined : checkedPath(contextPath, '--context');
  const approvalsFile = approvalsPath === undefined ? undefined : checkedPath(approvalsPath, '--approvals');
  const load = () => ({ context: readContext(contextFile), approvals: readApprovals(approvalsFile) });
  load(); // Prevent starting a subprocess with an unreadable or malformed host file.

  return (request, { name, args }) => {
    const { context, approvals } = load();
    const requestId = callIdFromRequestId(request.id);
    let callId;
    const host = { ...noContext };
    const toolContext = own(context.byTool, name);
    const callContext = own(context.byCallId, requestId);
    applyContext(host, context);
    applyContext(host, toolContext);
    if (callContext) {
      const boundId = callContext.callId ?? requestId;
      if (matchesCall(callContext, host, boundId, name, args)) {
        applyContext(host, callContext);
        callId = boundId;
      } else {
        applyUnboundContext(host, callContext);
      }
    }
    host.callId = callId ?? requestId;
    // The fallback RPC ID identifies the audit event. Only an argument-bound host entry can select an approval.
    if (callId === undefined && host.confirmation?.status === 'approved') {
      host.confirmation = { status: 'invalid' };
    }
    if (approvals.length && host.confirmation?.status !== 'denied') {
      const lookupId = callId ?? requestId;
      const digest = callDigest({ principal: host.principal, session: host.session, callId: lookupId, tool: name, args });
      const sameCallId = item => (item.callId ?? item.call_id) === lookupId;
      const identityMatches = (item, allowMissing = false) => [
        [item.principal, host.principal], [item.session ?? item.sessionId ?? item.session_id, host.session],
        [item.tool, name],
      ].every(([actual, expected]) => actual === expected || allowMissing && actual === undefined);
      const clockNow = host.now ?? (typeof now === 'function' ? now() : Date.now());
      const denied = approvals.find(item => item.status === 'denied' &&
        (item.digest === digest || sameCallId(item) && identityMatches(item, true)));
      if (denied) {
        host.confirmation = denied;
      } else if (callId !== undefined) {
        const approved = approvals.filter(item => item.status === 'approved');
        const exact = item => (
          item.digest === digest && identityMatches(item, true) &&
          (item.callId === undefined && item.call_id === undefined || sameCallId(item)) &&
          (item.args === undefined || plain(item.args) && canonicalJson(item.args) === canonicalJson(args))
        ) || (
          item.digest === undefined && sameCallId(item) && identityMatches(item) &&
          plain(item.args) && canonicalJson(item.args) === canonicalJson(args)
        );
        const active = item => Number.isSafeInteger(item.expiresAt) && item.expiresAt > clockNow;
        host.confirmation = approved.find(item => active(item) && exact(item)) ??
          approved.find(exact) ?? approved.find(sameCallId) ?? host.confirmation;
      }
    }
    host[missingProvenance] = host.confirmation === undefined && !callContext &&
      ![context, toolContext].some(hasProvenance);
    return host;
  };
}

function checkedTaintPath(path) {
  const file = checkedPath(path, '--taint-store');
  for (const sidecar of taintStorePaths(file).slice(1)) checkedPath(sidecar, '--taint-store sidecar');
  return file;
}

function validTaint(state) {
  return plain(state) && typeof state.ok === 'boolean' && typeof state.unknownAll === 'boolean' && identifier(state.status) &&
    state.files instanceof Map && state.retiredHashes instanceof Map &&
    ['unknownChats', 'unknownHashes', 'unknownPaths'].every(key => state[key] instanceof Set);
}

function deadline(ms, fn) {
  // Node's timers only accept signed 32-bit delays.
  const end = performance.now() + ms;
  let timer;
  function schedule(remaining) {
    timer = setTimeout(() => {
      const left = end - performance.now();
      if (left > 0) schedule(left);
      else fn();
    }, Math.min(Math.ceil(remaining), 2 ** 31 - 1));
  }
  schedule(ms);
  return () => clearTimeout(timer);
}

function waitBriefly(event) {
  return new Promise(resolve => {
    const timer = setTimeout(() => resolve(false), 250);
    event.then(() => {
      clearTimeout(timer);
      resolve(true);
    });
  });
}

function diagnosticRelay() {
  let pending = '';
  let pendingBytes = 0;
  const redactLine = () => pending === null ? '[redacted-diagnostic]' : sanitizeDiagnosticText(pending);
  return new Transform({
    decodeStrings: false,
    transform(chunk, _encoding, callback) {
      // A token or a quoted path can span arbitrary chunks. Never emit a partial line.
      const lines = chunk.split('\n');
      for (const [index, part] of lines.entries()) {
        if (pending !== null) {
          pendingBytes += Buffer.byteLength(part);
          pending = pendingBytes <= maxDiagnosticLineBytes ? pending + part : null;
        }
        if (index < lines.length - 1) {
          this.push(redactLine() + '\n');
          pending = '';
          pendingBytes = 0;
        }
      }
      callback();
    },
    flush(callback) {
      if (pending !== '') this.push(redactLine());
      callback();
    },
  });
}

/** Wrap a local stdio MCP server. The host supplies provenance outside the MCP payload. */
export function createMcpProxy(options) {
  if (!plain(options)) throw new TypeError('Expected MCP proxy options.');
  const {
    config, guard, auditLog, auditPath, auditCheckpointPath, auditCheckpoint,
    command, args = [], cwd, env, taintStorePath, taintState, approvalStore, now,
    resolveContext = () => noContext, errorMode = 'mcp',
    passThroughMethods = DEFAULT_PASSTHROUGH_METHODS, timeoutMs = 30000, maxLineBytes = 1024 * 1024,
    input = process.stdin, output = process.stdout, stderr = process.stderr, ...unknown
  } = options;
  if (Reflect.ownKeys(unknown).length || (config === undefined) === (guard === undefined) ||
      (guard !== undefined && typeof guard?.checkToolCall !== 'function') ||
      (guard !== undefined && approvalStore !== undefined) ||
      (auditLog === undefined) === (auditPath === undefined) ||
      (auditLog !== undefined && (typeof auditLog?.append !== 'function' ||
        auditCheckpoint !== undefined || auditCheckpointPath !== undefined)) ||
      (auditCheckpoint !== undefined && typeof auditCheckpoint !== 'boolean') ||
      (auditCheckpoint === false && auditCheckpointPath !== undefined) ||
      !nonempty(command) || !stringList(args, string) || (cwd !== undefined && !nonempty(cwd)) ||
      (env !== undefined && (!plain(env) || !Object.entries(env).every(([key, value]) =>
        string(key) && key.length > 0 && !key.includes('=') && string(value)))) ||
      (taintState !== undefined && !validTaint(taintState)) || (now !== undefined && typeof now !== 'function') ||
      typeof resolveContext !== 'function' || !['mcp', 'rpc'].includes(errorMode) ||
      !stringList(passThroughMethods, method => identifier(method) && method !== 'tools/call') ||
      !positiveInt(timeoutMs) || !positiveInt(maxLineBytes) ||
      !(input instanceof Readable) || !input.readable ||
      !(output instanceof Writable) || !output.writable ||
      (stderr != null && typeof stderr.write !== 'function') || stderr === output) {
    throw new TypeError('Invalid MCP proxy options.');
  }
  const childArgs = [...args];
  const childEnv = env === undefined ? undefined : { ...env };
  const policy = config === undefined ? undefined : createHostConfig(config);
  const taintPath = taintStorePath === undefined ? undefined : checkedTaintPath(taintStorePath);
  const approvalPaths = approvalStore === undefined ? [] :
    approvalStorePaths(typeof approvalStore === 'string' ? approvalStore : approvalStore?.path);
  const taintPaths = taintStorePaths(taintPath);
  if (auditPath !== undefined && (taintPaths.length || approvalPaths.length)) {
    const audit = checkedPath(auditPath, '--audit');
    const checkpoint = auditCheckpointPath === undefined ? undefined : checkedPath(auditCheckpointPath, '--audit-checkpoint');
    assertAuditPathsDisjoint(audit, checkpoint, [...taintPaths, ...approvalPaths]);
  }
  assertApprovalPathsDisjoint(approvalPaths, taintPaths);
  const store = resolveApprovalStore(approvalStore);
  const initialTaint = taintState ?? (guard === undefined ? loadTaintFileStore(taintPath) : undefined);
  const log = auditLog ?? createAuditLog(auditPath, { checkpointPath: auditCheckpointPath, checkpoint: auditCheckpoint });
  const consumedConfirmations = new Set();
  // Keep the audit fallback for receipts used before enabling the store. Its
  // argument hash distinguishes requests that reuse the same host call ID.
  const auditUseKey = (call, argsHash) => approvalStore === undefined ? confirmationUseKey(call) :
    canonicalJson([confirmationUseKey(call), argsHash]);
  const isRedacted = value => typeof value === 'string' &&
    (value.startsWith('redacted-path:') || value.startsWith('redacted-secret:'));
  const seedConsumed = entries => {
    if (!Array.isArray(entries)) return;
    for (const entry of entries) {
      if (entry?.decision !== 'allow' || entry?.rule !== 'CONFIRMATION_VALID') continue;
      const key = auditUseKey(entry, entry.argsHash);
      if ([entry.principal, entry.session, entry.tool, entry.callId].some(isRedacted)) {
        consumedConfirmations.add('redacted:' + key);
      } else {
        consumedConfirmations.add(key);
      }
    }
  };
  let seedReady;
  if (guard === undefined && typeof log.readEntries === 'function') {
    const prior = log.readEntries({ allowMissing: true });
    if (typeof prior?.then === 'function') {
      seedReady = prior.then(seedConsumed);
      seedReady.catch(() => {});
    } else {
      seedConsumed(prior);
    }
  }
  const policyGuard = guard ?? createGuard(policy, {
    taintStorePath: taintPath, taintState: initialTaint, approvalStore: store, now, consumedConfirmations,
    confirmationKey(call) {
      const argsHash = store ? hashArgs(call.args) : undefined;
      const key = auditUseKey(call, argsHash);
      if (consumedConfirmations.has(key)) return key;
      const redacted = {
        principal: redactMetadata(call.principal), session: redactMetadata(call.session),
        tool: redactMetadata(call.tool, true), callId: redactMetadata(call.callId),
      };
      if (redacted.principal !== call.principal || redacted.session !== call.session ||
          redacted.tool !== call.tool || redacted.callId !== call.callId) {
        const redactedKey = 'redacted:' + auditUseKey(redacted, argsHash);
        if (consumedConfirmations.has(redactedKey)) return redactedKey;
      }
      return key;
    },
  });

  const source = new PassThrough();
  const outputAbort = new AbortController();
  const inFlight = new Map();
  const pending = new Map();
  const notifications = new Set();
  const hostWaiters = new Set();
  const wirePrefix = randomUUID();
  let child, finishChild, running, closing, stopped = false, childFailure, startupFailure, initialized = false;
  let wireSequence = 0n, bufferedWrites = 0;

  function waitOnHost(value) {
    if (typeof value?.then !== 'function') return value;
    let cancel;
    const waiting = new Promise((resolve, reject) => {
      cancel = () => reject(new Error('The proxy is closing.'));
      if (stopped) cancel();
      else hostWaiters.add(cancel);
      Promise.resolve(value).then(resolve, reject);
    });
    return waiting.finally(() => hostWaiters.delete(cancel));
  }

  function failChild(error) {
    childFailure ??= error;
    for (const [id, finish] of pending) finish(rpcError(id, childFailure));
    for (const finish of notifications) finish();
  }

  function malformed() {
    for (const [id, finish] of pending) finish(rpcError(id, invalidResponse));
  }

  async function receive() {
    try {
      for await (const { line } of readStdioFrames(child.stdout, maxLineBytes, false)) {
        let response;
        try {
          if (line === null) throw new RangeError('Frame too long');
          response = JSON.parse(decoder.decode(line));
          if (!plain(response) || response.jsonrpc !== '2.0') throw new TypeError('Invalid response');
        } catch {
          malformed();
          continue;
        }
        const { id, error } = response;
        const finish = pending.get(id);
        if (!finish) continue;
        const hasResult = Object.hasOwn(response, 'result');
        const hasError = Object.hasOwn(response, 'error');
        if (Object.hasOwn(response, 'method') || hasResult === hasError ||
            (hasError && (!plain(error) || !Number.isInteger(error.code) || typeof error.message !== 'string'))) {
          finish(rpcError(id, invalidResponse));
        } else {
          finish(response);
        }
      }
    } finally {
      failChild(unavailable);
    }
  }

  function downstream(request) {
    const { id, method, params } = request;
    const flight = inFlight.get(id);
    if (id === undefined && method === 'notifications/cancelled') {
      const target = inFlight.get(params?.requestId);
      if (!target) return null;
      if (target.wireId === undefined) {
        target.cancelled = true;
        return null;
      }
      if (!pending.has(target.wireId)) return null;
      request = { ...request, params: { ...params, requestId: target.wireId } };
    }
    if (flight?.cancelled) return rpcError(id, cancelledRequest);
    if (stopped || childFailure) return id === undefined ? null : rpcError(id, childFailure ?? unavailable);
    if (bufferedWrites >= concurrency) {
      return id === undefined ? null : rpcError(id, { code: -32000, message: 'Downstream MCP server is busy.' });
    }
    if (id === undefined) {
      return new Promise(resolve => {
        const finish = () => {
          if (!notifications.delete(finish)) return;
          cancel();
          resolve(null);
        };
        const cancel = deadline(timeoutMs, () => {
          failChild(timedOut);
          child.stdin.destroy();
        });
        notifications.add(finish);
        writeToChild(request, finish);
      });
    }

    const wireId = `${wirePrefix}:${++wireSequence}`;
    flight.wireId = wireId;
    const forwarded = method === 'tools/call'
      ? { jsonrpc: '2.0', id: wireId, method, params: { name: params.name, arguments: params.arguments } }
      : { ...request, id: wireId };
    return new Promise(resolve => {
      let written = false;
      const finish = response => {
        if (!pending.delete(wireId)) return;
        cancel();
        if (method === 'initialize' && Object.hasOwn(response, 'result')) initialized = true;
        resolve({ ...response, id });
      };
      const cancel = deadline(timeoutMs, () => {
        finish(rpcError(wireId, timedOut));
        if (!written) {
          failChild(unavailable);
          child.stdin.destroy();
        }
      });
      pending.set(wireId, finish);
      writeToChild(forwarded, () => { written = true; });
    });
  }

  function writeToChild(request, onWritten) {
    bufferedWrites++;
    child.stdin.write(JSON.stringify(request) + '\n', error => {
      bufferedWrites--;
      if (error) failChild(unavailable);
      else onWritten();
    });
  }

  const guardForMiddleware = {
    checkToolCall(envelope, host) {
      try {
        if (taintPath) checkedTaintPath(taintPath);
      } catch {
        return { decision: 'deny', rule: 'TAINT_UNAVAILABLE', reason: 'The host cannot establish taint state for this call.' };
      }
      try {
        const allowlist = policy?.tools[envelope.tool]?.argAllowlist;
        if (allowlist && (host === noContext || (host?.[missingProvenance] ?? !hasProvenance(host)))) {
          return policyGuard.checkToolCall({ ...noContext, ...envelope }, argAllowlistMode);
        }
        return policyGuard.checkToolCall(envelope);
      } catch {
        return { decision: 'deny', rule: 'GUARD_UNAVAILABLE', reason: 'The host guard is unavailable.' };
      }
    },
  };

  const middleware = createMcpMiddleware({
    guard: guardForMiddleware, downstream, errorMode, passThroughMethods,
    resolveContext: (request, call) => waitOnHost(resolveContext(request, call)),
    contextErrorContext: noContext,
    recordDecision(envelope, { decision, rule, approvalId: usedApprovalId }) {
      const { principal, session, tool, callId, args, origins, confirmation } = envelope;
      let taint = initialTaint;
      if (taintPath) {
        try {
          taint = loadTaintFileStore(checkedTaintPath(taintPath));
        } catch {
          taint = undefined;
        }
      }
      const available = rule !== 'TAINT_UNAVAILABLE' && taint?.ok === true && taintFileScopeKnown(taint, session);
      const approvalId = usedApprovalId ?? confirmation?.approvalId ?? confirmation?.id ?? confirmation?.digest ?? null;
      // Invalid envelope metadata still needs a decision record.
      return waitOnHost(log.append({
        principal: identifier(principal) ? principal : noContext.principal,
        session: identifier(session) ? session : noContext.session,
        tool: identifier(tool) ? tool : 'invalid-tool', callId: identifier(callId) ? callId : 'invalid-call-id',
        args, origins, taint: { available, status: taint?.status ?? null },
        decision, rule, approvalId: identifier(approvalId) ? approvalId : null,
      }));
    },
  });

  const stdio = createStdioMiddleware({
    input: source, output, maxLineBytes, concurrency, outputSignal: outputAbort.signal, onFatal: stop,
    middleware: { async handleRequest(request) {
      const id = request?.id;
      if (!validRequestId(id, request?.method) || request?.jsonrpc !== '2.0' || typeof request.method !== 'string') {
        return middleware.handleRequest(request);
      }
      if (inFlight.has(id)) return rpcError(id, duplicateId);
      inFlight.set(id, {});
      try {
        return await middleware.handleRequest(request);
      } finally {
        inFlight.delete(id);
      }
    } },
  });

  const inputError = error => source.destroy(error);
  function stop() {
    if (stopped) return;
    stopped = true;
    input.unpipe(source);
    source.end();
    for (const cancel of hostWaiters) cancel();
    failChild(unavailable);
  }

  function failStartup(code, message, response) {
    startupFailure ??= { code, message };
    failChild(response);
    stop();
  }

  function onSpawnError(error) {
    const message = error.code === 'ENOENT' ? 'Downstream MCP command was not found (ENOENT).' : spawnFailed.message;
    failStartup('CHILD_SPAWN_FAILED', message, spawnFailed);
  }

  function watchChild() {
    const closed = new Promise(resolve => child.once('close', resolve));
    const onPipeError = () => failChild(unavailable);
    let startupExit;
    const handleExit = () => {
      if (!initialized && startupExit !== undefined) {
        failStartup('CHILD_STARTUP_FAILED',
          `Downstream MCP server exited during startup (${startupExit}).`, unavailable);
      } else {
        failChild(unavailable);
      }
    };
    const onExit = (code, signal) => {
      if (!stopped || code > 0) startupExit = signal ?? `exit code ${code}`;
      setImmediate(handleExit);
    };
    const diagnostics = stderr && diagnosticRelay();
    const discardStderr = () => {
      child.stderr.unpipe(diagnostics);
      diagnostics.resume();
      child.stderr.resume();
    };
    const onStderr = chunk => {
      try {
        stderr.write(chunk);
      } catch {
        diagnostics.off('data', onStderr);
        discardStderr();
      }
    };
    child.once('error', onSpawnError);
    child.once('exit', onExit);
    child.stdin.on('error', onPipeError);
    if (stderr instanceof Writable) {
      stderr.on('error', discardStderr);
      diagnostics.pipe(stderr, { end: false });
    } else if (stderr) {
      diagnostics.on('data', onStderr);
    }
    if (diagnostics) child.stderr.setEncoding('utf8').pipe(diagnostics);
    else child.stderr.resume();
    child.stderr.on('error', onPipeError);
    const receiving = receive().catch(onPipeError);
    async function shutdown() {
      child.stdin.end();
      if (!await waitBriefly(closed)) {
        child.kill();
        if (!await waitBriefly(closed)) {
          child.kill('SIGKILL');
          if (!await waitBriefly(closed)) {
            child.stdout.destroy();
            child.stderr.destroy();
            child.stdin.destroy();
            child.unref();
          }
        }
      }
      await receiving;
      handleExit();
      child.off('error', onSpawnError);
      child.off('exit', onExit);
      child.stdin.off('error', onPipeError);
      if (stderr instanceof Writable) {
        diagnostics.unpipe(stderr);
        stderr.off('error', discardStderr);
      }
      diagnostics?.off('data', onStderr);
      child.stderr.off('error', onPipeError);
    }
    let finishing;
    return () => (finishing ??= shutdown());
  }

  async function run() {
    if (stopped) return;
    if (seedReady) await waitOnHost(seedReady);
    if (stopped) return;
    try {
      child = spawn(command, childArgs, { cwd, env: childEnv, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    } catch (error) {
      onSpawnError(error);
    }
    finishChild = child && watchChild();
    input.on('error', inputError);
    try {
      if (!stopped) input.pipe(source);
      await stdio.start();
    } finally {
      stop();
      input.off('error', inputError);
      await finishChild?.();
    }
    return startupFailure;
  }

  return Object.freeze({
    start: () => (running ??= run()),
    close() {
      if (closing) return closing;
      stop();
      if (!running) return Promise.resolve();
      // Start child teardown now and give writable output a short chance to flush pending replies.
      const timer = setTimeout(() => outputAbort.abort(), 100);
      closing = Promise.all([running.catch(() => {}), finishChild?.()]).then(() => {}).finally(() => clearTimeout(timer));
      return closing;
    },
  });
}
