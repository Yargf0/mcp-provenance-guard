import { createHash, randomUUID } from 'node:crypto';
import { threadId } from 'node:worker_threads';
import {
  closeSync, fstatSync, fsyncSync, ftruncateSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync,
  rmdirSync, unlinkSync, writeFileSync, writeSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { argSource } from './arg_sources.mjs';
import { canonicalJson, jsonSnapshot, plain } from './json_data.mjs';
import { canonicalPath, localLinks, localPath, pathWithin } from './path_guard.mjs';

export const GENESIS_HASH = '0'.repeat(64);

const hexHash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const label = value => typeof value === 'string' && /^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/.test(value);
const argName = value => /^[a-zA-Z_$][a-zA-Z0-9_$-]{0,127}$/.test(value);
const identifier = value => typeof value === 'string' && value.trim().length > 0 && !/[\x00-\x1f]/.test(value);
const pathLike = (value, allowNamespace = false) => {
  if (typeof value !== 'string') return false;
  const text = value.trim();
  return text.includes('\\') || text === '..' || /^[a-z]:/i.test(text) || /^file:\/\//i.test(text) ||
    (text.includes('/') && !(allowNamespace && /^[a-z0-9_-]+\/[a-z0-9_-]+$/i.test(text)));
};
const identifierWithoutPath = (value, allowNamespace = false) => identifier(value) && !pathLike(value, allowNamespace);
const nonnegativeInteger = value => Number.isSafeInteger(value) && value >= 0;
const decisions = new Set(['allow', 'ask', 'deny']);
const originStatuses = new Set(['user', 'web', 'external', 'unverified', 'unverifiedArtifact', 'null']);
const entryFields = [
  'version', 'seq', 'timestamp', 'principal', 'session', 'tool', 'callId', 'argsHash', 'origins',
  'taint', 'decision', 'rule', 'approvalId', 'prevHash', 'entryHash',
];
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const lockWait = new Int32Array(new SharedArrayBuffer(4));
const lockTimeoutMs = 5000;
const staleLegacyLockMs = 30000;
const activeLockTokens = new Set();
const lockOwnerName = token => 'owner-' + token + '.json';
const lockOwnerFile = /^owner-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\.json$/;
const lockRenameConflicts = new Set(['EEXIST', 'ENOTEMPTY', 'ENOTDIR', 'EISDIR', 'EPERM', 'EACCES']);
const dataProperty = (object, key) => Object.getOwnPropertyDescriptor(object, key)?.value;
const exactFields = (value, fields) => plain(value) && Object.keys(value).length === fields.length &&
  fields.every(key => Object.hasOwn(value, key));
const secretPattern = /\bsk-[a-z0-9_-]{20,}|\bghp_[a-z0-9]{20,}|\bBearer\s+[^\s'"}]{8,}|\b\d{8,10}:[a-z0-9_-]{35}\b|\b(?:token|key|secret|password)\s*[:=]\s*['"]?[a-z0-9_+/=-]{12,}|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgithub_pat_[a-z0-9_]{20,}\b|\bxox[baprs]-[a-z0-9-]{10,}\b/i;
const diagnosticSecrets = new RegExp(secretPattern, 'gi');
const diagnosticPathStart = /(?:file:(?:[\\/]+|[a-z]:[\\/])|[a-z]:[\\/]|\\+|\/+)/i.source;
const diagnosticPathTail = /[^\s"'<>|]*(?:[ \t]+[^\s"'<>|\\/:]+[\\/][^\s"'<>|]*)*(?:[ \t]+[^\s"'<>|\\/:]+\.[a-z0-9]{1,10}(?=$|[\s.,:;!?)]))*/.source;
const diagnosticPaths = new RegExp([
  String.raw`(["'])${diagnosticPathStart}[^\r\n]*?\1`,
  /(\b(?:https?|wss?|ftp):\/\/[^\s"'<>|]+|(?<![\p{L}\p{N}_.:/\\])\.\.?[\\/][^\s"'<>|]+)/.source,
  String.raw`(?<![\p{L}\p{N}_/\\])${diagnosticPathStart}${diagnosticPathTail}`,
].join('|'), 'giu');
const secretLike = value => typeof value === 'string' && secretPattern.test(value);
const sha256 = value => createHash('sha256').update(value).digest('hex');
export function sanitizeDiagnosticText(text) {
  return text.replace(diagnosticPaths, (path, quote, ordinary) =>
    ordinary || path === '/' ? path : (quote ?? '') + '[redacted-path]' + (quote ?? ''))
    .replace(diagnosticSecrets, '[redacted-secret]');
}

export const redactMetadata = (value, allowNamespace = false) => {
  if (pathLike(value, allowNamespace)) return 'redacted-path:' + sha256(value).slice(0, 16);
  if (secretLike(value)) return 'redacted-secret:' + sha256(value).slice(0, 16);
  return value;
};

function parseStrictJson(text) {
  const parsed = JSON.parse(text);
  // JSON.parse checks the grammar. Scan the source for repeated keys that the parsed object cannot represent.
  const objects = [];
  for (const [token, delimiter] of text.matchAll(/"(?:[^"\\]|\\.)*"([ \t\r\n]*:)?|[{}]/g)) {
    if (token === '{') objects.push(new Set());
    else if (token === '}') objects.pop();
    else if (delimiter) {
      const key = JSON.parse(token.slice(0, -delimiter.length));
      const keys = objects.at(-1);
      if (keys.has(key)) throw new SyntaxError('Duplicate JSON object key');
      keys.add(key);
    }
  }
  return parsed;
}

export function computeEntryHash(entryWithoutHash) {
  return sha256(canonicalJson(jsonSnapshot(entryWithoutHash)));
}

export function hashArgs(args) {
  return computeEntryHash(args ?? {});
}

const safeOriginKey = key => secretLike(key) ? 'redacted_secret_' + sha256(key).slice(0, 16) : key;

function userEvidenceMatches(origin, key, args) {
  const hasValue = Object.hasOwn(origin, 'value');
  const hasText = Object.hasOwn(origin, 'text');
  if (!hasValue && !hasText) return false;
  if (!plain(args) || !Object.hasOwn(args, key)) return false;
  const actual = dataProperty(args, key);
  const text = dataProperty(origin, 'text');
  if (hasText && (typeof actual !== 'string' || typeof text !== 'string' ||
      argSource(actual, { current: text }) !== 'current')) return false;
  if (!hasValue) return true;
  try {
    return canonicalJson(jsonSnapshot(dataProperty(origin, 'value'))) === canonicalJson(jsonSnapshot(actual));
  } catch {
    return false;
  }
}

/** Host-verified decisionMeta.originStatuses may override the labels of supplied origins. */
export function summarizeOrigins(origins, decisionMeta, explicitArgs) {
  if (!plain(origins)) return null;
  const statuses = plain(decisionMeta) ? dataProperty(decisionMeta, 'originStatuses') : undefined;
  const args = explicitArgs !== undefined ? explicitArgs : (plain(decisionMeta) ? dataProperty(decisionMeta, 'args') : undefined);
  return Object.fromEntries(Object.keys(origins).filter(argName).map(key => {
    const outKey = safeOriginKey(key);
    const status = plain(statuses) ? dataProperty(statuses, key) : undefined;
    if (originStatuses.has(status)) return [outKey, status];
    const origin = dataProperty(origins, key);
    if (origin === null) return [outKey, 'null'];
    if (originStatuses.has(origin)) return [outKey, origin];
    if (plain(origin)) {
      if (Object.hasOwn(origin, 'path') || Object.hasOwn(origin, 'sha256')) return [outKey, 'unverifiedArtifact'];
      const kind = dataProperty(origin, 'kind');
      if (kind === 'user' && !userEvidenceMatches(origin, key, args)) return [outKey, 'unverified'];
      if (label(kind) && !secretLike(kind)) return [outKey, kind];
    }
    return [outKey, 'unverified'];
  }));
}

export function summarizeTaint(taintInfo) {
  if (!plain(taintInfo)) return { available: false, status: null };
  const available = dataProperty(taintInfo, 'available') ?? dataProperty(taintInfo, 'ok');
  const status = dataProperty(taintInfo, 'status');
  return { available: Boolean(available), status: label(status) && !secretLike(status) ? status : null };
}

const validEntry = entry => exactFields(entry, entryFields) && entry.version === 1 &&
  nonnegativeInteger(entry.seq) && nonnegativeInteger(entry.timestamp) &&
  [entry.principal, entry.session, entry.callId, entry.rule].every(value => identifierWithoutPath(value)) &&
  identifierWithoutPath(entry.tool, true) &&
  hexHash(entry.argsHash) && hexHash(entry.prevHash) && hexHash(entry.entryHash) &&
  decisions.has(entry.decision) && (entry.approvalId === null ||
    typeof entry.approvalId === 'string' && !pathLike(entry.approvalId)) &&
  (entry.origins === null || plain(entry.origins) &&
    Object.entries(entry.origins).every(([key, value]) => argName(key) && label(value))) &&
  exactFields(entry.taint, ['available', 'status']) && typeof entry.taint.available === 'boolean' &&
  (entry.taint.status === null || label(entry.taint.status));

function auditPaths(filePath, checkpointPath) {
  const file = localPath(filePath);
  const checkpoint = checkpointPath === undefined ? file && file + '.checkpoint.json' : localPath(checkpointPath);
  return file && checkpoint ? { file, checkpoint, lock: file + '.lock', pending: file + '.pending' } : null;
}

function readLocalFile(file) {
  if (!lstatSync(file).isFile()) throw new Error('Expected a regular file');
  return readFileSync(file);
}

const emptyResult = () => ({ count: 0, firstSeq: null, lastSeq: null, headHash: GENESIS_HASH, checkpoint: null });
const failure = (status, code, message, progress = emptyResult(), details = {}) =>
  ({ ok: false, status, code, message, ...progress, ...details });
const invalidPath = () => ({
  result: failure('error', 'INVALID_PATH', 'Audit, checkpoint, lock, and pending paths must be distinct local file paths.'),
});

function validPaths(paths) {
  if (!paths || !Object.values(paths).every(path => localLinks(path))) return false;
  const files = Object.values(paths).map(path => canonicalPath(path));
  return files.every((a, index) => files.slice(index + 1).every(b => !pathWithin(a, b) && !pathWithin(b, a)));
}

function inspectSnapshot(paths, options) {
  try {
    // Keep ordinary verification read-only. A pending marker or a moving snapshot requires the writer lock.
    const before = fileInfo(paths.file);
    if (!fileInfo(paths.pending)) {
      const inspection = inspectLog(paths, options);
      if (!fileInfo(paths.pending) && sameSnapshot(before, fileInfo(paths.file), inspection.bytes)) return inspection;
    }
    return withAuditLock(paths, () => inspectLog(paths, options));
  } catch (error) {
    if (error.code === 'CHECKPOINT_MISMATCH') {
      return { result: failure('invalid', error.code, error.message) };
    }
    if (error.code === 'LOCK_TIMEOUT') return { result: failure('error', error.code, error.message) };
    return { result: failure('error', 'READ_ERROR', 'Could not read the audit log or recover a pending append.') };
  }
}

function inspectLocalLog(paths, options) {
  if (!validPaths(paths)) return invalidPath();
  let inspection = inspectSnapshot(paths, options);
  for (let retry = 0; retry < 5 && inspection.result.code === 'CHECKPOINT_MISMATCH' && inspection.checkpointBytes; retry++) {
    let lockPresent = false;
    try { lstatSync(paths.lock); lockPresent = true; } catch {}
    Atomics.wait(lockWait, 0, 0, 10);
    if (!lockPresent && !bytesChanged(paths.file, inspection.bytes) &&
        !bytesChanged(paths.checkpoint, inspection.checkpointBytes)) break;
    inspection = inspectSnapshot(paths, options);
  }
  return inspection;
}

function bytesChanged(file, before) {
  try {
    const after = readLocalFile(file);
    return !before || !after.equals(before);
  } catch (error) {
    return error.code === 'ENOENT' && before !== undefined;
  }
}

function inspectLog(paths, { requireCheckpoint = false, requireCheckpointForNonempty = false, allowMissing = false } = {}) {
  const progress = emptyResult();
  const entries = [];
  const invalid = (code, message, details) => ({
    result: failure('invalid', code, message, progress, details),
    entries,
  });
  let bytes;
  try {
    bytes = readLocalFile(paths.file);
  } catch (error) {
    if (!allowMissing || error.code !== 'ENOENT') {
      return { result: failure('error', 'READ_ERROR', 'Could not read the audit log.') };
    }
  }
  let checkpointBytes;
  try {
    checkpointBytes = readLocalFile(paths.checkpoint);
  } catch (error) {
    if (error.code !== 'ENOENT') {
      return { result: failure('error', 'READ_ERROR', 'Could not read the audit checkpoint.') };
    }
  }
  const checkpointMissing = () => invalid('CHECKPOINT_MISSING', 'The audit checkpoint is missing.');
  if (!checkpointBytes && requireCheckpointForNonempty && bytes?.length > 0) return checkpointMissing();

  let content = '';
  try {
    if (bytes) content = decoder.decode(bytes);
  } catch {
    return invalid('MALFORMED_LINE', 'The audit log is not valid UTF-8.');
  }
  const lines = content.split('\n');
  if (lines.at(-1) === '') lines.pop();
  for (const [seq, line] of lines.entries()) {
    const location = { errorLine: seq + 1 };
    let entry;
    try {
      entry = parseStrictJson(line);
    } catch {
      return invalid('MALFORMED_LINE', 'Expected a JSON record with unique keys on every audit line.', location);
    }
    if (!validEntry(entry)) return invalid('INVALID_SCHEMA', 'Invalid audit entry schema.', location);
    if (entry.seq !== seq) return invalid('SEQ_MISMATCH', 'The audit sequence is out of order.', location);
    if (entry.prevHash !== progress.headHash) return invalid('CHAIN_BROKEN', 'The previous hash does not match.', location);
    const { entryHash, ...payload } = entry;
    if (computeEntryHash(payload) !== entryHash) return invalid('HASH_MISMATCH', 'The entry hash does not match.', location);
    entries.push(entry);
    Object.assign(progress, { count: seq + 1, firstSeq: 0, lastSeq: seq, headHash: entryHash });
  }

  if (!checkpointBytes) {
    if (requireCheckpoint) return checkpointMissing();
  } else {
    let checkpoint;
    try {
      checkpoint = parseStrictJson(decoder.decode(checkpointBytes));
    } catch {
      return invalid('CHECKPOINT_CORRUPT', 'Expected a UTF-8 JSON audit checkpoint with unique keys.');
    }
    if (!exactFields(checkpoint, ['version', 'count', 'headHash']) || checkpoint.version !== 1 ||
        !nonnegativeInteger(checkpoint.count) || !hexHash(checkpoint.headHash)) {
      return invalid('CHECKPOINT_CORRUPT', 'Invalid audit checkpoint schema.');
    }
    progress.checkpoint = checkpoint;
    if (!bytes || checkpoint.count !== progress.count || checkpoint.headHash !== progress.headHash) {
      return { ...invalid('CHECKPOINT_MISMATCH', 'The audit log does not match its checkpoint.'), bytes, checkpointBytes };
    }
  }
  const result = { ok: true, status: 'verified', code: 'OK', message: 'Audit log verified.', ...progress };
  return { result, entries, bytes, checkpointBytes };
}

export function verifyAuditLog(filePath, { checkpointPath, requireCheckpoint = false } = {}) {
  return inspectLocalLog(auditPaths(filePath, checkpointPath), { requireCheckpoint }).result;
}

/** Read the verified entries from the same snapshot used for integrity verification. */
export function inspectAuditLog(filePath, { checkpointPath, requireCheckpoint = false, allowTampered = false } = {}) {
  const { result, entries } = inspectLocalLog(auditPaths(filePath, checkpointPath), { requireCheckpoint });
  return { result, entries: result.ok || allowTampered && result.status === 'invalid' ? entries ?? [] : [] };
}

function verified(inspection) {
  if (!inspection.result.ok) {
    const { code, message } = inspection.result;
    throw Object.assign(new Error(message), { code });
  }
  return inspection;
}

function removeLockDirectory(path, ownerFile) {
  try {
    if (ownerFile !== undefined) discardFile(join(path, ownerFile));
    // Every new lock is published nonempty, so rmdir cannot remove a successor.
    rmdirSync(path);
    return true;
  } catch (error) {
    return error.code === 'ENOENT';
  }
}

const validPid = pid => Number.isInteger(pid) && pid > 0 && pid <= 0x7fffffff;
function processExited(pid) {
  if (!validPid(pid)) return false;
  try { process.kill(pid, 0); } catch (error) { return error.code === 'ESRCH'; }
  return false;
}

function readLockOwner(path) {
  const contents = readLocalFile(path).toString('utf8');
  try {
    return JSON.parse(contents);
  } catch {}
}

function recoverStaleLock(path) {
  try {
    const info = lstatSync(path, { bigint: true });
    if (info.isDirectory()) {
      const names = readdirSync(path);
      if (names.length === 0) return removeLockDirectory(path);
      const [name] = names;
      if (names.length !== 1 || !lockOwnerFile.test(name)) return false;
      const owner = readLockOwner(join(path, name));
      if (typeof owner?.token !== 'string' || name !== lockOwnerName(owner.token)) return false;
      // Other threads share the PID. Age cannot establish that they have exited.
      const abandoned = owner.pid === process.pid && owner.threadId === threadId
        ? !activeLockTokens.has(owner.token) : processExited(owner.pid);
      return abandoned && removeLockDirectory(path, name);
    }

    if (!info.isFile()) return false;
    const owner = readLockOwner(path);
    const stale = validPid(owner?.pid)
      ? processExited(owner.pid) : Date.now() - Number(info.mtimeMs) > staleLegacyLockMs;
    if (!stale || !sameFile(info, lstatSync(path, { bigint: true }))) return false;
    // A racing legacy cleanup can only unlink a file. Every new lock is a directory.
    unlinkSync(path);
    return true;
  } catch (error) {
    return error.code === 'ENOENT';
  }
}

function acquireLock(path) {
  const token = randomUUID();
  const name = lockOwnerName(token);
  const staged = path + '.tmp-' + token;
  mkdirSync(staged, { mode: 0o700 });
  try {
    writeFileSync(join(staged, name), JSON.stringify({ pid: process.pid, threadId, token, at: Date.now() }),
      { flag: 'wx', mode: 0o600 });
    activeLockTokens.add(token);
    const deadline = performance.now() + lockTimeoutMs;
    let backoff = 10;
    for (;;) {
      // Check for legacy files because Windows can replace them on rename. A
      // competing writer publishes a nonempty directory, which rename cannot replace.
      if (!fileInfo(path)) {
        try {
          renameSync(staged, path);
          return { token, name };
        } catch (error) {
          if (!lockRenameConflicts.has(error.code)) throw error;
        }
      }
      const remaining = deadline - performance.now();
      if (remaining <= 0) {
        throw Object.assign(new Error('Timed out waiting for the audit log lock.'), { code: 'LOCK_TIMEOUT' });
      }
      if (recoverStaleLock(path)) continue;
      Atomics.wait(lockWait, 0, 0, Math.min(remaining, backoff));
      backoff = Math.min(100, backoff * 2);
    }
  } catch (error) {
    activeLockTokens.delete(token);
    removeLockDirectory(staged, name);
    throw error;
  }
}

function withAuditLock(paths, action) {
  if (!validPaths(paths)) verified(invalidPath());
  mkdirSync(dirname(paths.lock), { recursive: true });
  const lock = acquireLock(paths.lock);
  try {
    recoverPending(paths);
    return action();
  } finally {
    activeLockTokens.delete(lock.token);
    removeLockDirectory(paths.lock, lock.name);
  }
}

function discardFile(file) {
  if (file !== undefined) {
    try { unlinkSync(file); } catch {}
  }
}

function stageFile(file, content) {
  mkdirSync(dirname(file), { recursive: true });
  const temp = file + '.tmp-' + randomUUID();
  const fd = openSync(temp, 'wx', 0o600);
  try {
    try {
      writeFileSync(fd, content);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    return temp;
  } catch (error) {
    discardFile(temp);
    throw error;
  }
}

function fileInfo(file) {
  try { return lstatSync(file, { bigint: true }); } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}

const sameFile = (a, b) => a.dev === b.dev && a.ino === b.ino && a.birthtimeNs === b.birthtimeNs;
function sameSnapshot(before, after, bytes) {
  if (!before || !after) return !before && !after && !bytes;
  return sameFile(before, after) && before.size === after.size && before.mtimeNs === after.mtimeNs &&
    before.ctimeNs === after.ctimeNs && (!bytes || BigInt(bytes.length) === after.size);
}

function pendingMismatch() {
  return Object.assign(new Error('The audit log or checkpoint does not match the pending append.'), {
    code: 'CHECKPOINT_MISMATCH',
  });
}

function editAuditFile(file, expected, bytes, edit) {
  if (!expected?.isFile() || expected.nlink !== 1n) throw pendingMismatch();
  const fd = openSync(file, 'r+');
  try {
    const actual = fstatSync(fd, { bigint: true });
    if (!actual.isFile() || actual.nlink !== 1n || !sameSnapshot(expected, actual, bytes) ||
        !sameSnapshot(actual, fileInfo(file), bytes)) throw pendingMismatch();
    edit(fd);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function syncDirectory(file) {
  // Node does not support opening a directory for fsync on Windows.
  if (process.platform === 'win32') return;
  const fd = openSync(dirname(file), 'r');
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

function publishFile(file, content) {
  const temp = stageFile(file, content);
  try {
    renameSync(temp, file);
    syncDirectory(file);
  } finally {
    discardFile(temp);
  }
}

const checkpointText = entry => JSON.stringify({
  version: 1, count: entry.seq + 1, headHash: entry.entryHash,
}) + '\n';
const fingerprint = bytes => bytes ? sha256(bytes) : null;
const appendBytes = (entry, prefix) => Buffer.from(
  (prefix?.length && prefix.at(-1) !== 10 ? '\n' : '') + JSON.stringify(entry) + '\n',
);

function recoverPending(paths) {
  if (!fileInfo(paths.pending)) return;
  let pending;
  try { pending = parseStrictJson(decoder.decode(readLocalFile(paths.pending))); } catch {
    throw pendingMismatch();
  }
  if (!exactFields(pending, ['checkpointPathHash', 'checkpointBefore', 'checkpointed', 'offset', 'prefixHash', 'entry']) ||
      pending.checkpointPathHash !== sha256(canonicalPath(paths.checkpoint)) ||
      !(pending.checkpointBefore === null || hexHash(pending.checkpointBefore)) ||
      typeof pending.checkpointed !== 'boolean' || (!pending.checkpointed && pending.checkpointBefore !== null) ||
      !(pending.offset === null || nonnegativeInteger(pending.offset)) || !hexHash(pending.prefixHash) ||
      !validEntry(pending.entry)) throw pendingMismatch();
  const { entryHash, ...payload } = pending.entry;
  if (computeEntryHash(payload) !== entryHash) throw pendingMismatch();
  if ((!pending.offset || pending.checkpointed && pending.checkpointBefore === null) &&
      (pending.entry.seq !== 0 || pending.entry.prevHash !== GENESIS_HASH)) throw pendingMismatch();

  const info = fileInfo(paths.file);
  const bytes = info && readLocalFile(paths.file);
  const offset = pending.offset ?? 0;
  if ((pending.offset !== null && !bytes) || (bytes && bytes.length < offset)) throw pendingMismatch();
  const prefix = bytes?.subarray(0, offset);
  if (sha256(prefix ?? '') !== pending.prefixHash) throw pendingMismatch();
  const tail = bytes?.subarray(offset) ?? Buffer.alloc(0);
  const expectedTail = appendBytes(pending.entry, prefix);
  if (!expectedTail.subarray(0, tail.length).equals(tail)) throw pendingMismatch();

  const checkpointBytes = fileInfo(paths.checkpoint) ? readLocalFile(paths.checkpoint) : undefined;
  const checkpoint = fingerprint(checkpointBytes);
  // The checkpoint commits a checkpointed append. Otherwise the marker is removed to commit.
  if (pending.checkpointed && checkpoint === sha256(checkpointText(pending.entry))) {
    if (!tail.equals(expectedTail)) throw pendingMismatch();
    syncDirectory(paths.checkpoint);
  } else {
    if (checkpoint !== pending.checkpointBefore) throw pendingMismatch();
    if (checkpointBytes) {
      let before;
      try { before = parseStrictJson(decoder.decode(checkpointBytes)); } catch { throw pendingMismatch(); }
      if (before?.count !== pending.entry.seq || before.headHash !== pending.entry.prevHash) throw pendingMismatch();
    }
    if (bytes && pending.offset === null) {
      if (!sameSnapshot(info, fileInfo(paths.file), bytes)) throw pendingMismatch();
      unlinkSync(paths.file);
      syncDirectory(paths.file);
    } else if (bytes) {
      editAuditFile(paths.file, info, bytes, fd => ftruncateSync(fd, offset));
    }
  }
  unlinkSync(paths.pending);
  syncDirectory(paths.pending);
}

function appendEntry(paths, info, bytes, checkpointBytes, entry, checkpointed) {
  if (bytes && (!info?.isFile() || info.nlink !== 1n)) throw pendingMismatch();
  const tail = appendBytes(entry, bytes);
  const pending = {
    checkpointPathHash: sha256(canonicalPath(paths.checkpoint)),
    checkpointBefore: fingerprint(checkpointBytes), checkpointed,
    offset: bytes?.length ?? null, prefixHash: sha256(bytes ?? ''), entry,
  };
  try {
    publishFile(paths.pending, JSON.stringify(pending) + '\n');
    if (bytes) {
      editAuditFile(paths.file, info, bytes, fd => {
        let written = 0;
        while (written < tail.length) {
          const count = writeSync(fd, tail, written, tail.length - written, bytes.length + written);
          if (!count) throw new Error('Could not write the audit entry.');
          written += count;
        }
      });
    } else {
      if (fileInfo(paths.file)) throw pendingMismatch();
      publishFile(paths.file, tail);
    }
    if (checkpointed) publishFile(paths.checkpoint, checkpointText(entry));
    unlinkSync(paths.pending);
    syncDirectory(paths.pending);
  } catch (error) {
    // Keep the marker if recovery fails so the next reader or writer can retry under the lock.
    try { recoverPending(paths); } catch {}
    throw error;
  }
}

/** Synchronous appends to a host-owned log. Timestamps are epoch milliseconds. */
export function createAuditLog(filePath, { checkpoint = true, checkpointPath } = {}) {
  const paths = auditPaths(filePath, checkpointPath);
  const requireCheckpointForNonempty = checkpoint !== false;
  let previous = withAuditLock(paths, () => verified(inspectLog(paths, {
    allowMissing: true, requireCheckpointForNonempty,
  })).result);
  const inspectHandle = (requireCheckpoint, allowMissing = false) => inspectLocalLog(paths, {
    allowMissing: allowMissing && previous.count === 0,
    requireCheckpointForNonempty,
    requireCheckpoint: requireCheckpoint ?? (requireCheckpointForNonempty && previous.checkpoint !== null),
  });

  return Object.freeze({
    filePath: paths.file,
    checkpointPath: paths.checkpoint,
    append(record) {
      if (!plain(record)) throw new TypeError('Expected an audit record.');
      const { timestamp = Date.now(), principal, session, tool, callId, args, origins, decisionMeta,
        taint, taintInfo, decision, rule, approvalId = null } = record;
      const argsHash = hashArgs(args);
      const originSummary = summarizeOrigins(origins, decisionMeta, args ?? null);
      const taintSummary = summarizeTaint(taint ?? taintInfo);

      return withAuditLock(paths, () => {
        const info = fileInfo(paths.file);
        const { result, bytes, checkpointBytes, entries } = verified(inspectLog(paths, {
          allowMissing: true, requireCheckpointForNonempty, requireCheckpoint: previous.checkpoint !== null,
        }));
        if (previous.count > 0 && entries[previous.count - 1]?.entryHash !== previous.headHash) {
          throw Object.assign(new Error('Previously verified audit entries changed.'), { code: 'CHAIN_BROKEN' });
        }
        if (checkpoint === false && result.checkpoint !== null) {
          throw Object.assign(new Error('Appending to this audit log requires checkpoint updates.'), {
            code: 'CHECKPOINT_REQUIRED',
          });
        }
        const payload = {
          version: 1, seq: result.count, timestamp, principal: redactMetadata(principal), session: redactMetadata(session),
          tool: redactMetadata(tool, true), callId: redactMetadata(callId), argsHash, origins: originSummary, taint: taintSummary,
          decision, rule: redactMetadata(rule), approvalId: redactMetadata(approvalId), prevHash: result.headHash,
        };
        const entry = { ...payload, entryHash: computeEntryHash(payload) };
        if (!validEntry(entry)) throw new TypeError('Invalid audit record.');
        const nextCheckpoint = checkpoint === false ? null :
          { version: 1, count: entry.seq + 1, headHash: entry.entryHash };
        appendEntry(paths, info, bytes, checkpointBytes, entry, nextCheckpoint !== null);
        previous = { count: entry.seq + 1, headHash: entry.entryHash, checkpoint: nextCheckpoint };
        return entry;
      });
    },
    verify({ requireCheckpoint } = {}) {
      return inspectHandle(requireCheckpoint).result;
    },
    readEntries({ requireCheckpoint, allowMissing } = {}) {
      return verified(inspectHandle(requireCheckpoint, allowMissing)).entries;
    },
  });
}
