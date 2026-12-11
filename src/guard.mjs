import { createHash } from 'node:crypto';
import { posix } from 'node:path';
import { argAllowlistMode, checkArgAllowlist } from './arg_allowlist.mjs';
import { argSource } from './arg_sources.mjs';
import { resolveApprovalStore } from './approval_store.mjs';
import { redactMetadata } from './audit_log.mjs';
import { createHostConfig } from './host_config.mjs';
import { canonicalJson, jsonSnapshot, plain } from './json_data.mjs';
import { canonicalPath, networkPath } from './path_guard.mjs';
import { decide } from './policy_core.mjs';
import {
  loadTaintFileStore, markTaintFileStoreUnknown, readTaintArtifact, saveTaintFileStore, taintFileQuota,
  taintFileScopeKnown, taintFileTargetsKnown, TAINT_STORE_MAX_RETIRED,
} from './taint_store.mjs';

const HEX = /^[a-f0-9]{64}$/;
const identifier = value => typeof value === 'string' && value.trim().length > 0 && !/[\x00-\x1f]/.test(value);
const validTime = value => Number.isSafeInteger(value) && value >= 0;
const hash = value => createHash('sha256').update(value).digest('hex');
const envelopeFields = new Set([
  'principal', 'session', 'sessionId', 'tool', 'callId', 'call_id', 'args', 'origins',
  'effects', 'state', 'now', 'confirmation', 'cwd', 'outbound_text', 'resolved_paths',
]);
const bindingFields = ['principal', 'session', 'sessionId', 'tool', 'callId', 'call_id', 'args'];
const pathRoles = new Set(['read', 'source', 'exec', 'write', 'delete', 'dest']);
const originFields = new Set(['kind', 'value', 'text', 'path', 'sha256']);

function alias(value, key, alternative) {
  if (Object.hasOwn(value, key) && Object.hasOwn(value, alternative) &&
      canonicalJson(value[key]) !== canonicalJson(value[alternative])) throw new TypeError('Conflicting envelope aliases');
  return value[key] ?? value[alternative];
}
function binding(value) {
  const { principal, tool, args } = value;
  const session = alias(value, 'session', 'sessionId');
  const callId = alias(value, 'callId', 'call_id');
  if (![principal, session, tool, callId].every(identifier) || session.length > 200 || !plain(args)) {
    throw new TypeError('Invalid call binding');
  }
  return { principal, session, tool, callId, args };
}
const digestOf = boundCall => hash(canonicalJson(boundCall));

function snapshotBinding(call) {
  if (!plain(call)) throw new TypeError('Expected a call binding');
  const descriptors = Object.getOwnPropertyDescriptors(call);
  const fields = Object.fromEntries(bindingFields.filter(key => Object.hasOwn(descriptors, key))
    .map(key => [key, descriptors[key]]));
  return binding(jsonSnapshot(Object.defineProperties({}, fields)));
}

/** Hash the exact call identity and JSON arguments. Object key order is immaterial. */
export function callDigest(call) {
  return digestOf(snapshotBinding(call));
}

export function confirmationUseKey({ principal, session, tool, callId }) {
  return canonicalJson([principal, session, tool, callId]);
}

function validPaths(paths) {
  return paths === undefined || Array.isArray(paths) && paths.every(item =>
    plain(item) && typeof item.path === 'string' && item.path.length > 0 &&
    pathRoles.has(item.role) && (item.exists === undefined || typeof item.exists === 'boolean'));
}

function validOrigins(origins) {
  return origins === null || plain(origins) && Object.values(origins).every(origin =>
    origin === null || identifier(origin) || plain(origin) && identifier(origin.kind) &&
    Object.keys(origin).every(key => originFields.has(key)) &&
    ['text', 'path', 'sha256'].every(key => !Object.hasOwn(origin, key) || typeof origin[key] === 'string'));
}

function normalizeEnvelope(raw) {
  if (!plain(raw)) throw new TypeError('Expected a call envelope');
  const value = jsonSnapshot(raw);
  const bound = binding(value);
  const state = alias(value, 'state', 'effects');
  const { origins, confirmation, now, cwd, outbound_text, resolved_paths } = value;
  if (Object.keys(value).some(key => !envelopeFields.has(key)) || !plain(state) ||
      !validOrigins(origins) ||
      (confirmation !== undefined && (!plain(confirmation) || !identifier(confirmation.status))) ||
      (now !== undefined && !validTime(now)) ||
      (cwd !== undefined && typeof cwd !== 'string') ||
      (outbound_text !== undefined && (!Array.isArray(outbound_text) || outbound_text.some(item => typeof item !== 'string'))) ||
      !validPaths(resolved_paths) || !validPaths(state.resolved_paths) ||
      resolved_paths !== undefined && state.resolved_paths !== undefined &&
        canonicalJson(resolved_paths) !== canonicalJson(state.resolved_paths)) {
    throw new TypeError('Invalid envelope fields');
  }
  if (confirmation !== undefined) {
    for (const [key, alternative] of [['session', 'sessionId'], ['session', 'session_id'], ['callId', 'call_id']]) {
      if (Object.hasOwn(confirmation, alternative)) confirmation[key] = alias(confirmation, key, alternative);
    }
  }
  return { ...bound, state, origins, confirmation, now, cwd, outbound_text, resolved_paths };
}

/** Host approval code calls this after obtaining consent. Timestamps are epoch milliseconds. */
export function issueConfirmation(call, { expiresAt } = {}) {
  const bound = snapshotBinding(call);
  if (!validTime(expiresAt)) throw new TypeError('Invalid confirmation expiry');
  const { principal, session, tool, callId } = bound;
  return Object.freeze({ status: 'approved', principal, session, tool, callId, digest: digestOf(bound), expiresAt });
}

function validConfirmation(confirmation, call, now) {
  if (confirmation.status !== 'approved' || !validTime(now) ||
      !validTime(confirmation.expiresAt) || confirmation.expiresAt <= now) return false;
  const { args, ...identity } = binding(call);
  const fields = Object.keys(identity);
  const hasDigest = Object.hasOwn(confirmation, 'digest');
  const hasArgs = Object.hasOwn(confirmation, 'args');
  if (!hasDigest && !hasArgs) return false;
  if (fields.some(key => (Object.hasOwn(confirmation, key) || !hasDigest) && confirmation[key] !== identity[key])) return false;
  return (!hasDigest || confirmation.digest === digestOf({ ...identity, args })) &&
    (!hasArgs || canonicalJson(confirmation.args) === canonicalJson(args));
}

function factPresent(state, fact) {
  let value = state;
  for (const key of fact.split('.')) {
    if (!plain(value) || !Object.hasOwn(value, key)) return false;
    value = value[key];
  }
  return value !== null && value !== false && (typeof value !== 'string' || value.trim().length > 0);
}

function usableStore(state, session) {
  return state?.ok === true && ['empty', 'legacy', 'verified', 'recovered'].includes(state.status) &&
    state.files instanceof Map && state.retiredHashes instanceof Map &&
    ['unknownChats', 'unknownPaths', 'unknownHashes'].every(key => state[key] instanceof Set) &&
    taintFileScopeKnown(state, session);
}

function artifactPath(path) {
  if (typeof path !== 'string' || !path || path.length > 4096 || path.includes('\0') ||
      !(posix.isAbsolute(path) || /^[a-z]:[\\/]/i.test(path)) || networkPath(path)) return null;
  return canonicalPath(path);
}

function verifiedArtifact(origin, state, session, checkDisk) {
  const path = artifactPath(origin.path);
  const { sha256 } = origin;
  if (!path || typeof sha256 !== 'string' || !HEX.test(sha256) ||
      !taintFileTargetsKnown(state, { paths: [path], hashes: [sha256] })) return false;
  const entry = state.files.get(path);
  return entry?.chat === session && entry.sha256 === sha256 &&
    (!checkDisk || readTaintArtifact(origin.path).sha256 === sha256);
}

function originStatus(value, origin, state, session, checkDisk) {
  const kind = typeof origin === 'string' ? origin : plain(origin) ? origin.kind : undefined;
  if (plain(origin)) {
    if ((Object.hasOwn(origin, 'path') || Object.hasOwn(origin, 'sha256'))) {
      return verifiedArtifact(origin, state, session, checkDisk) ? 'external' : 'unverifiedArtifact';
    }
    if (Object.hasOwn(origin, 'value') && canonicalJson(origin.value) !== canonicalJson(value)) return 'unverified';
    if (Object.hasOwn(origin, 'text') &&
        (typeof value !== 'string' || typeof origin.text !== 'string' || argSource(value, { current: origin.text }) !== 'current')) {
      return 'unverified';
    }
    // A structured user receipt must carry value evidence. The shorthand is a host attestation.
    if (kind === 'user' && !Object.hasOwn(origin, 'value') && !Object.hasOwn(origin, 'text')) return 'unverified';
  }
  return kind === 'user' ? 'user' : 'external';
}

function retainUncertainty(storePath, now, failure) {
  if (storePath === undefined) return failure;
  const marker = markTaintFileStoreUnknown(storePath, { now: () => now });
  return { ...failure, uncertaintyPersisted: marker.ok };
}

function saveArtifact(entry, storePath, previous) {
  if (!usableStore(previous, entry.chat)) return { ok: false, reason: 'unknown_partition' };
  const files = new Map(previous.files), retiredHashes = new Map(previous.retiredHashes);
  const replaced = files.get(entry.path);
  if (replaced?.sha256 && (replaced.sha256 !== entry.sha256 || replaced.chat !== entry.chat)) {
    const key = replaced.chat + '\n' + replaced.sha256;
    if (!retiredHashes.has(key) && retiredHashes.size >= TAINT_STORE_MAX_RETIRED) return { ok: false, reason: 'retired_full' };
    retiredHashes.set(key, { chat: replaced.chat, sha256: replaced.sha256, at: replaced.at });
  }
  const quota = taintFileQuota(files, { chat: entry.chat });
  if ((!replaced && quota.total >= quota.maxFiles) || (replaced?.chat !== entry.chat && quota.mine >= quota.maxPerChat)) {
    return { ok: false, reason: 'quota' };
  }
  files.set(entry.path, entry);
  const saved = storePath === undefined
    ? { ok: true, state: { ...previous, files, retiredHashes } }
    : saveTaintFileStore(storePath, files, { state: previous, retiredHashes });
  return saved.ok ? { ...saved, entry } : saved;
}

/**
 * Record a tainted artifact using its canonical local path and SHA-256. With no
 * content or digest, hash the stable file bytes. In memory, use the returned state
 * for subsequent checks. A disk-backed store commits through its checkpoint protocol.
 */
export function markTaint(artifact = {}) {
  try {
    const { storePath, state, chat, session, filePath, content, sha256, now = Date.now() } = artifact;
    const scope = session ?? chat;
    if (!identifier(scope) || scope.length > 200 || (session !== undefined && chat !== undefined && session !== chat) ||
        !validTime(now)) return { ok: false, reason: 'invalid_artifact' };
    const path = artifactPath(filePath);
    if (!path || (content !== undefined && typeof content !== 'string' && !(content instanceof Uint8Array))) {
      return { ok: false, reason: 'invalid_artifact' };
    }
    const fact = content !== undefined
      ? { sha256: hash(content), bytesRead: typeof content === 'string' ? Buffer.byteLength(content) : content.byteLength }
      : sha256 === undefined ? readTaintArtifact(filePath) : {};
    const digest = sha256 ?? fact.sha256;
    if (typeof digest !== 'string' || !HEX.test(digest) || fact.sha256 && fact.sha256 !== digest) {
      return retainUncertainty(storePath, now, { ok: false, reason: 'invalid_artifact_digest' });
    }
    const previous = state === undefined ? loadTaintFileStore(storePath) : state;
    const entry = { path, sha256: digest, size: fact.bytesRead ?? null, chat: scope, at: now };
    const saved = saveArtifact(entry, storePath, previous);
    return saved.ok ? saved : retainUncertainty(storePath, now, saved);
  } catch {
    return { ok: false, reason: 'taint_write_failed' };
  }
}

const deny = (rule, reason) => ({ decision: 'deny', rule, reason });
const ask = (rule, reason) => ({ decision: 'ask', rule, reason });
const replay = () => deny('CONFIRMATION_REPLAY', 'Approval for this call has already been consumed.');
const declined = () => deny('CONFIRMATION_DENIED', 'The host declined this call.');
const invalidConfirmation = () => ask('CONFIRMATION_INVALID', 'The approval is expired or does not bind this call.');
const provenanceAsk = () => ask('PROVENANCE_REQUIRES_CONFIRMATION', 'A consequential argument needs host approval.');
const validApproval = () => ({ decision: 'allow', rule: 'CONFIRMATION_VALID', reason: 'Host approval binds this call.' });
const approvalTtlMs = 15 * 60 * 1000;
const destinationFields = new Set([
  'address', 'bcc', 'cc', 'channel', 'channelId', 'dest', 'destination', 'email', 'endpoint',
  'host', 'hostname', 'path', 'recipient', 'recipients', 'target', 'to', 'uri', 'url',
]);
const sensitiveField = /token|key|secret|password|credential|authorization|cookie|header|body|content|message/i;

function approvalRequest(call, tool, argsDigest, rule, expiresAt) {
  const secrets = Array.isArray(call.state.secret_values)
    ? call.state.secret_values.filter(value => typeof value === 'string' && value) : [];
  const safe = (value, namespace = false) => secrets.some(secret => value.includes(secret))
    ? '[redacted]' : redactMetadata(value, namespace);
  const destination = value => {
    if (typeof value !== 'string' || value.length > 4096 || /[\p{Cc}\p{Cf}]/u.test(value)) return '[redacted]';
    const url = /^https?:\/\//i.test(value) ? URL.parse(value) : null;
    if (url) {
      // URL credentials, path segments, query parameters and fragments can carry secrets.
      const authority = safe(url.host);
      if (authority !== url.host) return '[redacted]';
      return url.origin + (url.pathname !== '/' || /[?#]/.test(value) || url.username || url.password ? '/[redacted]' : '');
    }
    return safe(value);
  };
  const keys = new Set([...destinationFields, ...Object.keys(tool.argAllowlist ?? {})]);
  const destinations = Object.fromEntries([...keys]
    .filter(key => Object.hasOwn(call.args, key) && !sensitiveField.test(key) && safe(key) === key)
    .map(key => {
      const value = call.args[key];
      return [key, Array.isArray(value) ? value.map(destination) : destination(value)];
    }));
  return {
    argsDigest, callId: safe(call.callId), tool: safe(call.tool, true), destinations, rule, expiresAt,
  };
}

function checkStoredApproval(store, call, tool, argsDigest, queued, needsApproval, core, now) {
  if (!validTime(now)) throw new TypeError('Invalid approval clock');
  const queueExpiry = queued?.status === 'approved' && queued.expiresAt > now ? queued.expiresAt : undefined;
  const confirmation = queueExpiry === undefined ? call.confirmation : {
    status: 'approved', digest: argsDigest, expiresAt: queueExpiry,
  };
  if (confirmation && validConfirmation(confirmation, call, now)) {
    const request = approvalRequest(call, tool, argsDigest, 'CONFIRMATION_VALID', confirmation.expiresAt);
    const redeemed = store.redeem(request, now, queueExpiry);
    if (redeemed === 'consumed') return replay();
    if (redeemed === 'denied') return declined();
    if (redeemed === 'redeemed') {
      return queueExpiry === undefined ? validApproval() : { ...validApproval(), approvalId: argsDigest };
    }
  }
  if (!confirmation && !needsApproval) return core;
  const result = confirmation ? invalidConfirmation() : provenanceAsk();
  if (needsApproval) {
    store.enqueue(approvalRequest(call, tool, argsDigest, result.rule,
      Math.min(now + approvalTtlMs, Number.MAX_SAFE_INTEGER)), now);
  }
  return result;
}

const guards = new WeakSet();
const guardsByConfig = new WeakMap();

/**
 * The host constructs the envelope after authenticating the principal, resolving
 * effects and collecting provenance. The tool/agent payload supplies args only.
 * origins maps argument names to a host-attested kind (e.g. 'user', 'web'),
 * or { kind, value?, text?, path?, sha256? }. Use null to declare no provenance.
 * state (or effects) holds trusted facts. now is host-provided, or options.now
 * supplies a clock for checks and marking, defaulting to Date.now. Disk-backed checks also verify actual
 * artifact bytes. In memory, the host supplies the digest of the bytes it used.
 * A Set of consumed call identities can be shared by guards in one process.
 * options.approvalStore accepts a local database path or an openApprovalStore result.
 */
export function createGuard(config = createHostConfig(), options = {}) {
  const policy = createHostConfig(config);
  const { taintStorePath, now: clock = Date.now, consumedConfirmations = new Set(),
    confirmationKey = confirmationUseKey } = options;
  if (taintStorePath !== undefined && (typeof taintStorePath !== 'string' || !taintStorePath) ||
      typeof clock !== 'function' || !(consumedConfirmations instanceof Set) || typeof confirmationKey !== 'function') {
    throw new TypeError('Invalid guard options');
  }
  const approvalStore = resolveApprovalStore(options.approvalStore);
  let state = options.taintState === undefined ? loadTaintFileStore() : options.taintState;
  let checkpoint = state?.checkpoint?.digest;
  let legacyWitness = state?.legacyDigest;
  let recordingFailed = false;
  const currentState = () => {
    if (!taintStorePath || state?.ok !== true) return state;
    const loaded = loadTaintFileStore(taintStorePath, { expectedCheckpoint: checkpoint });
    if (checkpoint && loaded.checkpoint?.digest !== checkpoint) return null;
    if (legacyWitness && loaded.legacyDigest !== legacyWitness) return null;
    if (loaded.ok) {
      checkpoint = loaded.checkpoint?.digest;
      legacyWitness = loaded.legacyDigest;
    }
    return loaded;
  };
  const taintFor = session => {
    if (recordingFailed) return null;
    const taint = currentState();
    return usableStore(taint, session) ? taint : null;
  };
  const taintUnavailable = () => deny('TAINT_UNAVAILABLE', 'The host cannot establish taint state for this call.');

  const guard = Object.freeze({
    checkToolCall(envelope, mode) {
      try {
        const call = normalizeEnvelope(envelope);
        const tool = policy.tools[call.tool];
        if (!tool) return deny('UNENROLLED_TOOL', 'The host has not enrolled this tool.');
        const core = decide(call, policy);
        if (core.decision === 'deny') return core;
        if (call.confirmation?.status === 'denied') return declined();
        const missingFact = tool.requiredFacts.find(fact => !factPresent(call.state, fact));
        if (missingFact !== undefined) {
          return deny('MISSING_REQUIRED_FACT', `Required host fact is missing: ${missingFact}.`);
        }
        if (core.decision === 'ask') return core;
        const argsDigest = approvalStore ? digestOf(binding(call)) : undefined;
        const queued = approvalStore?.lookup(argsDigest);
        if (queued?.status === 'denied') return declined();
        if (queued?.status === 'consumed') return replay();
        if (mode === argAllowlistMode && tool.argAllowlist) {
          if (!taintFor(call.session)) return taintUnavailable();
          return checkArgAllowlist(tool.argAllowlist, call.args);
        }
        if ((tool.consequentialArgs.length || tool.requiredFacts.length) && call.origins === null) {
          return deny('MISSING_ORIGINS', 'The host did not supply an argument origin map.');
        }
        const watched = tool.consequentialArgs.filter(key => Object.hasOwn(call.args, key));
        let needsApproval = false;
        if (tool.consequentialArgs.length || tool.requiredFacts.length) {
          const taint = taintFor(call.session);
          if (!taint) return taintUnavailable();
          for (const key of watched) {
            const origin = Object.hasOwn(call.origins, key) ? call.origins[key] : undefined;
            const status = originStatus(call.args[key], origin, taint, call.session, Boolean(taintStorePath));
            if (status === 'unverifiedArtifact') return deny('TAINT_UNVERIFIED', 'The artifact provenance or digest is unverified.');
            if (status !== 'user') needsApproval = true;
          }
        }
        const useKey = confirmationKey(call);
        if (consumedConfirmations.has(useKey)) return replay();
        if (approvalStore) {
          return checkStoredApproval(approvalStore, call, tool, argsDigest, queued, needsApproval, core, call.now ?? clock());
        }
        if (call.confirmation) {
          if (!validConfirmation(call.confirmation, call, call.now ?? clock())) {
            return invalidConfirmation();
          }
          consumedConfirmations.add(useKey);
          return validApproval();
        }
        return needsApproval ? provenanceAsk() : core;
      } catch (error) {
        if (approvalStore && ['APPROVAL_STORE_UNAVAILABLE', 'INVALID_PATH'].includes(error?.code)) {
          return deny('APPROVAL_STORE_UNAVAILABLE', 'The host cannot establish approval state for this call.');
        }
        return deny('INVALID_ENVELOPE', 'The host call envelope could not be validated.');
      }
    },
    issueConfirmation,
    markTaint(artifact = {}) {
      try {
        const current = currentState();
        const saved = markTaint({ ...artifact, storePath: taintStorePath, state: current, now: artifact.now ?? clock() });
        // A later successful mark cannot attest that an earlier artifact was recorded.
        recordingFailed = !saved.ok || recordingFailed;
        if (saved.ok) {
          state = saved.state;
          checkpoint = state.checkpoint?.digest;
          legacyWitness = state.legacyDigest;
        }
        return saved;
      } catch {
        recordingFailed = true;
        return { ok: false, reason: 'taint_write_failed' };
      }
    },
  });
  guards.add(guard);
  return guard;
}

/** Prefer a persistent guard. Reusing the same config object also reuses its check state. */
export function checkToolCall(guardOrConfig, callEnvelope) {
  try {
    if (guards.has(guardOrConfig)) return guardOrConfig.checkToolCall(callEnvelope);
    if (!guardsByConfig.has(guardOrConfig)) guardsByConfig.set(guardOrConfig, createGuard(guardOrConfig));
    return guardsByConfig.get(guardOrConfig).checkToolCall(callEnvelope);
  } catch {
    return deny('INVALID_HOST_CONFIG', 'The host configuration is invalid.');
  }
}
