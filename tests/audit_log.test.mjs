import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import fs, {
  mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, unlinkSync, utimesSync,
  writeFileSync,
} from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { Worker } from 'node:worker_threads';
import {
  computeEntryHash, createAuditLog, GENESIS_HASH, hashArgs, inspectAuditLog, summarizeOrigins, summarizeTaint,
  verifyAuditLog,
} from 'mcp-provenance-guard/audit-log';

const localPath = String.raw`C:\private-workspace\source-document.txt`;
const secret = 'fixture-auth-token';
const body = 'Private fixture report body';
const record = {
  timestamp: 123, principal: 'fixture-user', session: 'fixture-session', tool: 'send_report', callId: 'call-1',
  args: { body, secret, path: localPath },
  origins: {
    recipient: 'user', body: { kind: 'web', text: body, value: secret },
    artifact: { kind: 'document', path: localPath }, secret: null,
  },
  taint: { available: true, status: 'verified', path: localPath }, decision: 'ask', rule: 'A1',
};

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'provenance-audit-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'audit.jsonl');
}

function seeded(t) {
  const path = fixture(t);
  const log = createAuditLog(path);
  for (let seq = 0; seq < 3; seq++) log.append({ ...record, callId: `call-${seq}` });
  const lines = readFileSync(path, 'utf8').trimEnd().split('\n');
  return { path, log, lines };
}

function writeLines(path, lines) {
  writeFileSync(path, lines.join('\n') + '\n');
}

function changeLine(line, fields) {
  return JSON.stringify({ ...JSON.parse(line), ...fields });
}

test('audit append writes linked entries, hashes canonical arguments, and stores only summaries', t => {
  const path = fixture(t);
  const log = createAuditLog(path);
  const first = log.append(record);
  const second = log.append({
    ...record, callId: 'call-2', decision: 'allow', rule: 'CONFIRMATION_VALID', approvalId: 'approval-2',
    decisionMeta: { originStatuses: { artifact: 'external' } },
  });
  const expectedArgsHash = createHash('sha256')
    .update(JSON.stringify({ body, path: localPath, secret })).digest('hex');
  assert.equal(first.argsHash, expectedArgsHash);
  assert.equal(hashArgs({ secret, path: localPath, body }), expectedArgsHash);
  assert.equal(hashArgs(null), hashArgs({}));
  assert.deepEqual(first, {
    version: 1, seq: 0, timestamp: 123, principal: record.principal, session: record.session, tool: record.tool,
    callId: record.callId, argsHash: expectedArgsHash,
    origins: { recipient: 'user', body: 'web', artifact: 'unverifiedArtifact', secret: 'null' },
    taint: { available: true, status: 'verified' }, decision: 'ask', rule: 'A1', approvalId: null,
    prevHash: GENESIS_HASH, entryHash: first.entryHash,
  });
  const { entryHash, ...payload } = first;
  assert.match(entryHash, /^[a-f0-9]{64}$/);
  assert.equal(entryHash, computeEntryHash(payload));
  assert.equal(second.seq, 1);
  assert.equal(second.prevHash, entryHash);
  assert.equal(second.approvalId, 'approval-2');
  assert.equal(second.origins.artifact, 'external');
  assert.deepEqual(log.readEntries(), [first, second]);
  assert.deepEqual(log.verify({ requireCheckpoint: true }), {
    ok: true, status: 'verified', code: 'OK', message: 'Audit log verified.', count: 2, firstSeq: 0, lastSeq: 1,
    headHash: second.entryHash, checkpoint: { version: 1, count: 2, headHash: second.entryHash },
  });
  const contents = readFileSync(path, 'utf8');
  assert.equal(contents, [first, second].map(entry => JSON.stringify(entry) + '\n').join(''));
  for (const raw of [body, secret, localPath, 'private-workspace', 'source-document.txt']) {
    assert.ok(!contents.includes(raw), `Leaked ${raw}`);
  }
});

test('summary helpers drop path-like labels and restrict origin metadata to supplied keys', () => {
  assert.equal(summarizeOrigins(null), null);
  assert.deepEqual(summarizeOrigins({ a: localPath, b: { kind: localPath }, c: { kind: 'custom-kind' },
    [localPath]: 'user' }, { originStatuses: { absent: 'user', a: localPath } }), {
    a: 'unverified', b: 'unverified', c: 'custom-kind',
  });
  assert.deepEqual(summarizeTaint({ available: 1, status: localPath }), { available: true, status: null });
  assert.deepEqual(summarizeTaint(null), { available: false, status: null });
});

test('reopened log and concurrently scheduled handles append to the current head', async t => {
  const { path, log } = seeded(t);
  const reopened = createAuditLog(path);
  const head = log.verify().headHash;
  const [fourth, fifth] = await Promise.all([reopened, log].map((handle, index) => Promise.resolve()
    .then(() => handle.append({ ...record, callId: `reopened-${index}` }))));
  assert.equal(fourth.seq, 3);
  assert.equal(fourth.prevHash, head);
  assert.equal(fifth.seq, 4);
  assert.equal(fifth.prevHash, fourth.entryHash);
  assert.equal(reopened.verify().headHash, fifth.entryHash);
});

test('concurrent Node processes preserve every append', async t => {
  const path = fixture(t);
  const script = `
    import { createAuditLog } from 'mcp-provenance-guard/audit-log';
    const [path, writer] = process.argv.slice(1);
    const log = createAuditLog(path);
    process.once('message', () => {
      for (let seq = 0; seq < 8; seq++) log.append({
        principal: 'fixture-user', session: 'fixture-session', tool: 'send_report',
        callId: writer + '-' + seq, decision: 'allow', rule: 'ALLOW',
      });
      process.disconnect();
    });
    process.send('ready');
  `;
  const writers = ['a', 'b'].map(writer => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script, path, writer], {
      cwd: new URL('../', import.meta.url), stdio: ['ignore', 'ignore', 'pipe', 'ipc'], timeout: 10000,
    });
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    const closed = once(child, 'close');
    const ready = Promise.race([once(child, 'message'), closed.then(() => [])]);
    return { child, ready, closed, stderr: () => stderr };
  });
  const ready = await Promise.all(writers.map(writer => writer.ready));
  for (const [index, writer] of writers.entries()) {
    if (ready[index][0] === 'ready') writer.child.send('start');
  }
  const statuses = await Promise.all(writers.map(writer => writer.closed));
  assert.deepEqual(statuses, [[0, null], [0, null]], writers.map(writer => writer.stderr()).join('\n'));
  const result = verifyAuditLog(path, { requireCheckpoint: true });
  assert.equal(result.ok, true, result.message);
  assert.equal(result.count, 16);
  const entries = createAuditLog(path).readEntries();
  assert.deepEqual(entries.map(entry => entry.callId).sort(),
    ['a', 'b'].flatMap(writer => Array.from({ length: 8 }, (_, seq) => `${writer}-${seq}`)));
  assert.deepEqual(entries.map(entry => entry.seq), Array.from({ length: 16 }, (_, seq) => seq));
  assert.deepEqual(readdirSync(dirname(path)).sort(), ['audit.jsonl', 'audit.jsonl.checkpoint.json']);
});

test('append keeps the existing audit file and preserves a legacy prefix without a final newline', t => {
  const path = fixture(t);
  const log = createAuditLog(path);
  const first = log.append({ ...record, principal: 'пользователь' });
  const prefix = readFileSync(path).subarray(0, -1);
  writeFileSync(path, prefix);
  const before = statSync(path, { bigint: true });

  const second = log.append(record);
  const after = statSync(path, { bigint: true });
  assert.equal(after.ino, before.ino);
  assert.equal(after.birthtimeNs, before.birthtimeNs);
  assert.deepEqual(readFileSync(path), Buffer.concat([prefix, Buffer.from('\n' + JSON.stringify(second) + '\n')]));
  assert.deepEqual(log.readEntries(), [first, second]);
});

test('a failed append or checkpoint publication preserves the previous log and checkpoint', t => {
  const { path, log } = seeded(t);
  const originalLog = readFileSync(path);
  const originalCheckpoint = readFileSync(log.checkpointPath);
  const renameSync = fs.renameSync;
  const writeSync = fs.writeSync;
  let failWrite = true;
  const write = t.mock.method(fs, 'writeSync', (fd, buffer, ...range) => {
    if (failWrite && Buffer.isBuffer(buffer) && range[2] === originalLog.length) {
      writeSync(fd, buffer, range[0], 5, range[2]);
      throw Object.assign(new Error('Simulated partial write failure'), { code: 'EACCES' });
    }
    return writeSync(fd, buffer, ...range);
  });
  const rename = t.mock.method(fs, 'renameSync', (from, to) => {
    if (!failWrite && to === log.checkpointPath) {
      throw Object.assign(new Error('Simulated rename failure'), { code: 'EACCES' });
    }
    return renameSync(from, to);
  });
  syncBuiltinESMExports();
  try {
    assert.throws(() => log.append(record), { code: 'EACCES' });
    assert.deepEqual(readFileSync(path), originalLog);
    assert.deepEqual(readFileSync(log.checkpointPath), originalCheckpoint);
    assert.equal(log.verify().ok, true);

    failWrite = false;
    assert.throws(() => log.append(record), { code: 'EACCES' });
    assert.deepEqual(readFileSync(path), originalLog);
    assert.deepEqual(readFileSync(log.checkpointPath), originalCheckpoint);
    assert.equal(log.verify().count, 3);
    assert.deepEqual(readdirSync(dirname(path)).sort(), ['audit.jsonl', 'audit.jsonl.checkpoint.json']);
  } finally {
    write.mock.restore();
    rename.mock.restore();
    syncBuiltinESMExports();
  }
  assert.equal(log.append(record).seq, 3);
});

test('a failed initial log or checkpoint rename leaves no published files', t => {
  const path = fixture(t);
  const log = createAuditLog(path);
  const renameSync = fs.renameSync;
  let blockedPath = path;
  const mock = t.mock.method(fs, 'renameSync', (from, to) => {
    if (to === blockedPath) throw Object.assign(new Error('Simulated rename failure'), { code: 'EACCES' });
    return renameSync(from, to);
  });
  syncBuiltinESMExports();
  try {
    for (blockedPath of [path, log.checkpointPath]) {
      assert.throws(() => log.append(record), { code: 'EACCES' });
      assert.equal(verifyAuditLog(path).code, 'READ_ERROR');
      assert.deepEqual(readdirSync(dirname(path)), []);
    }
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
  }
  assert.equal(log.append(record).seq, 0);
  assert.equal(log.verify().ok, true);
});

function interruptAppend(path, phase, options = {}) {
  const script = `
    import fs from 'node:fs';
    import { syncBuiltinESMExports } from 'node:module';
    import { createAuditLog } from 'mcp-provenance-guard/audit-log';
    const [path, phase, options] = process.argv.slice(1);
    const log = createAuditLog(path, JSON.parse(options));
    const { fsyncSync, writeSync, unlinkSync } = fs;
    fs.writeSync = (fd, buffer, offset, length, position) => {
      if (typeof position !== 'number' || phase === 'committed') {
        return writeSync(fd, buffer, offset, length, position);
      }
      const count = writeSync(fd, buffer, offset, phase === 'partial' ? 5 : length, position);
      fsyncSync(fd);
      process.exit(73);
    };
    fs.unlinkSync = file => {
      if (phase === 'committed' && file === path + '.pending') process.exit(73);
      return unlinkSync(file);
    };
    syncBuiltinESMExports();
    log.append({ ...${JSON.stringify(record)}, callId: 'interrupted' });
  `;
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', script, path, phase, JSON.stringify(options)], {
    cwd: new URL('../', import.meta.url), encoding: 'utf8', timeout: 5000,
  });
  assert.ifError(child.error);
  assert.equal(child.status, 73, child.stderr);
}

for (const phase of ['partial', 'before-checkpoint', 'committed']) {
  test(`recovers a ${phase} append after the writer exits`, t => {
    const path = fixture(t);
    const checkpointPath = path + '.custom';
    const log = createAuditLog(path, { checkpointPath });
    const first = log.append(record);
    const original = readFileSync(path);
    interruptAppend(path, phase, { checkpointPath });
    assert.ok(readFileSync(path).length > original.length);

    const { result, entries } = inspectAuditLog(path, { checkpointPath, requireCheckpoint: true });
    const committed = phase === 'committed';
    assert.equal(result.code, 'OK');
    assert.equal(result.count, committed ? 2 : 1);
    assert.deepEqual(entries[0], first);
    if (committed) assert.equal(entries[1].callId, 'interrupted');
    else assert.deepEqual(readFileSync(path), original);
    assert.deepEqual(readdirSync(dirname(path)).sort(), ['audit.jsonl', 'audit.jsonl.custom']);
    assert.equal(log.append(record).prevHash, entries.at(-1).entryHash);
  });
}

test('verification rolls back a pending append made with checkpoints disabled', t => {
  const path = fixture(t);
  const log = createAuditLog(path, { checkpoint: false });
  const first = log.append(record);
  interruptAppend(path, 'before-checkpoint', { checkpoint: false });
  assert.equal(verifyAuditLog(path).count, 1);
  assert.deepEqual(log.readEntries(), [first]);
  assert.deepEqual(readdirSync(dirname(path)), ['audit.jsonl']);
  assert.equal(log.append(record).prevHash, first.entryHash);
});

test('pending recovery refuses to truncate a tail when the verified prefix has changed', t => {
  const { path, log } = seeded(t);
  interruptAppend(path, 'partial');
  const tampered = readFileSync(path, 'utf8').replace('"rule":"A1"', '"rule":"A2"');
  writeFileSync(path, tampered);
  const { result, entries } = inspectAuditLog(path, { allowTampered: true });
  assert.equal(result.code, 'CHECKPOINT_MISMATCH');
  assert.deepEqual(entries, []);
  assert.throws(() => log.append(record), { code: 'CHECKPOINT_MISMATCH' });
  assert.equal(readFileSync(path, 'utf8'), tampered);
});

test('recovers locks held by an exited process or left with an expired mtime', t => {
  const path = fixture(t);
  const lock = path + '.lock';
  const child = spawnSync(process.execPath, ['-e', ''], { timeout: 5000 });
  assert.ifError(child.error);
  assert.equal(child.status, 0);
  writeFileSync(lock, JSON.stringify({ pid: child.pid, at: Date.now() }));
  const log = createAuditLog(path);
  assert.deepEqual(readdirSync(dirname(path)), []);

  writeFileSync(lock, 'incomplete lock metadata');
  const old = new Date(Date.now() - 60000);
  utimesSync(lock, old, old);
  assert.equal(log.append(record).seq, 0);
  assert.equal(log.verify().ok, true);
  assert.deepEqual(readdirSync(dirname(path)).sort(), ['audit.jsonl', 'audit.jsonl.checkpoint.json']);

  // A lock held by a still-live process is not evicted even when its mtime is old.
  const holder = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 10000)'], { stdio: 'ignore' });
  t.after(() => holder.kill());
  writeFileSync(lock, JSON.stringify({ pid: holder.pid, token: 'live-holder', at: Date.now() - 60000 }));
  utimesSync(lock, old, old);
  assert.throws(() => createAuditLog(path), { code: 'LOCK_TIMEOUT' });
  holder.kill();
  unlinkSync(lock);
});

test('lock metadata identifies the owner and recovers automatically after a transient unlock failure', t => {
  const path = fixture(t);
  const log = createAuditLog(path);
  const lock = path + '.lock';
  const unlinkSync = fs.unlinkSync;
  const owners = [];
  let failUnlock = true;
  const mock = t.mock.method(fs, 'unlinkSync', file => {
    if (dirname(file) !== lock) return unlinkSync(file);
    owners.push(readFileSync(file, 'utf8'));
    if (failUnlock) {
      failUnlock = false;
      throw Object.assign(new Error('Simulated lock cleanup failure'), { code: 'EACCES' });
    }
    return unlinkSync(file);
  });
  syncBuiltinESMExports();
  try {
    assert.equal(log.append(record).seq, 0);
    assert.throws(() => log.append({ ...record, timestamp: -1 }), /Invalid audit record/);
    assert.equal(log.verify().count, 1);
    for (const raw of owners) {
      const owner = JSON.parse(raw);
      assert.equal(owner.pid, process.pid);
      assert.equal(typeof owner.token, 'string');
      assert.ok(Number.isSafeInteger(owner.at) && owner.at > 0);
    }
    assert.equal(owners.length, 3);
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
  }
});

test('a stale lock reaper cannot evict an aged lock held by a live worker', { timeout: 15000 }, async t => {
  const path = fixture(t);
  const log = createAuditLog(path);
  log.append({ ...record, callId: 'before-worker' });
  const lock = path + '.lock';
  writeFileSync(lock, 'incomplete legacy lock metadata');
  const old = new Date(Date.now() - 60000);
  utimesSync(lock, old, old);

  const state = new Int32Array(new SharedArrayBuffer(12));
  const script = `
    import fs from 'node:fs';
    import { syncBuiltinESMExports } from 'node:module';
    import { workerData } from 'node:worker_threads';
    const { path, record, state, auditModule } = workerData;
    const { createAuditLog } = await import(auditModule);
    Atomics.wait(state, 0, 0, 10000);
    const log = createAuditLog(path);
    const writeSync = fs.writeSync;
    fs.writeSync = (fd, buffer, offset, length, position) => {
      if (typeof position === 'number') {
        Atomics.store(state, 1, 1);
        Atomics.notify(state, 1);
        Atomics.wait(state, 2, 0, 10000);
      }
      return writeSync(fd, buffer, offset, length, position);
    };
    syncBuiltinESMExports();
    log.append(record);
  `;
  const worker = new Worker(new URL('data:text/javascript,' + encodeURIComponent(script)), {
    workerData: { path, record, state, auditModule: import.meta.resolve('mcp-provenance-guard/audit-log') },
  });
  const exited = once(worker, 'exit');
  const unlink = fs.unlinkSync;
  let raced = false;
  let paused = false;
  const mock = t.mock.method(fs, 'unlinkSync', file => {
    if (file === lock && !raced) {
      raced = true;
      unlink(file);
      Atomics.store(state, 0, 1);
      Atomics.notify(state, 0);
      Atomics.wait(state, 1, 0, 4000);
      paused = Atomics.load(state, 1) === 1;
      if (paused) utimesSync(lock, old, old);
    }
    return unlink(file);
  });
  syncBuiltinESMExports();
  try {
    assert.throws(() => createAuditLog(path), { code: 'LOCK_TIMEOUT' });
    assert.equal(paused, true);
    assert.ok(statSync(lock).isDirectory());
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
    Atomics.store(state, 0, 1);
    Atomics.store(state, 2, 1);
    Atomics.notify(state, 0);
    Atomics.notify(state, 2);
    assert.deepEqual(await exited, [0]);
  }
  assert.equal(log.append({ ...record, callId: 'after-worker' }).seq, 2);
  assert.deepEqual(log.readEntries({ requireCheckpoint: true }).map(entry => entry.callId),
    ['before-worker', record.callId, 'after-worker']);
});

test('verification retries when an append lands between the log and checkpoint reads', t => {
  const { path, log } = seeded(t);
  const readFileSync = fs.readFileSync;
  let interleave = true;
  const mock = t.mock.method(fs, 'readFileSync', (file, ...args) => {
    if (file === log.checkpointPath && interleave) {
      interleave = false;
      log.append({ ...record, callId: 'concurrent-append' });
    }
    return readFileSync(file, ...args);
  });
  syncBuiltinESMExports();
  try {
    const result = verifyAuditLog(path, { requireCheckpoint: true });
    assert.equal(result.code, 'OK');
    assert.equal(result.count, 4);
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
  }
});

test('verification retries when checkpoint catches up after log publication', t => {
  const { path, log } = seeded(t);
  const readFileSync = fs.readFileSync;
  let staleReads = 0;
  const staleCheckpoint = Buffer.from(JSON.stringify({ version: 1, count: 2, headHash: GENESIS_HASH }) + '\n');
  const mock = t.mock.method(fs, 'readFileSync', (file, ...args) => {
    if (file === log.checkpointPath && staleReads++ === 0) return staleCheckpoint;
    return readFileSync(file, ...args);
  });
  syncBuiltinESMExports();
  try {
    const result = verifyAuditLog(path, { requireCheckpoint: true });
    assert.equal(result.code, 'OK');
    assert.equal(result.count, 3);
    assert.equal(staleReads, 3);
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
  }
});

for (const [name, alter, code, errorLine] of [
  ['modified entry', ([a, b, c]) => [a, changeLine(b, { rule: 'A2' }), c], 'HASH_MISMATCH', 2],
  ['deleted first entry', lines => lines.slice(1), 'SEQ_MISMATCH', 1],
  ['deleted middle entry', ([a, , c]) => [a, c], 'SEQ_MISMATCH', 2],
  ['swapped entries', ([a, b, c]) => [b, a, c], 'SEQ_MISMATCH', 1],
  ['broken link', ([a, b, c]) => [a, changeLine(b, { prevHash: GENESIS_HASH }), c], 'CHAIN_BROKEN', 2],
  ['truncated tail', lines => lines.slice(0, -1), 'CHECKPOINT_MISMATCH'],
  ['malformed JSON', ([a, , c]) => [a, '{', c], 'MALFORMED_LINE', 2],
  ['UTF-8 BOM', ([a, b, c]) => ['\uFEFF' + a, b, c], 'MALFORMED_LINE', 1],
  ['duplicate top-level key', ([a, b, c]) => [a, b.replace('{', '{"rule":"deny",'), c], 'MALFORMED_LINE', 2],
  ['duplicate nested key', ([a, b, c]) => [a,
    b.replace('"taint":{', String.raw`"taint":{"\u0061vailable":false,`), c], 'MALFORMED_LINE', 2],
  ['interior blank line', ([a, b, c]) => [a, '', b, c], 'MALFORMED_LINE', 2],
  ['unknown field', ([a, b, c]) => [a, changeLine(b, { extra: true }), c], 'INVALID_SCHEMA', 2],
  ['non-object record', ([a, , c]) => [a, '[]', c], 'INVALID_SCHEMA', 2],
  ['invalid taint schema', ([a, b, c]) => [a, changeLine(b, { taint: { available: 'yes', status: null } }), c],
    'INVALID_SCHEMA', 2],
]) {
  test(`verification detects ${name} and appending fails closed`, t => {
    const { path, log, lines } = seeded(t);
    writeLines(path, alter(lines));
    const result = verifyAuditLog(path);
    assert.equal(result.ok, false);
    assert.equal(result.code, code);
    assert.equal(result.errorLine, errorLine);
    const tampered = readFileSync(path, 'utf8');
    assert.throws(() => log.append(record), { code });
    assert.throws(() => createAuditLog(path).append(record), { code });
    assert.equal(readFileSync(path, 'utf8'), tampered);
  });
}

test('checks strict UTF-8 for both the log and the checkpoint and validates checkpoint structure', t => {
  const { path, log } = seeded(t);
  const original = readFileSync(path);
  const checkpoint = readFileSync(log.checkpointPath, 'utf8');
  writeFileSync(path, Buffer.concat([original, Buffer.from([0xc3, 0x28])]));
  assert.equal(verifyAuditLog(path).code, 'MALFORMED_LINE');
  writeFileSync(path, original);
  for (const corrupt of ['{', '{"version":1,"count":"3","headHash":null}', Buffer.from([0xc3, 0x28]),
    '\uFEFF' + checkpoint, checkpoint.replace('{', '{"count":0,')]) {
    writeFileSync(log.checkpointPath, corrupt);
    assert.equal(log.verify().code, 'CHECKPOINT_CORRUPT');
    assert.throws(() => createAuditLog(path), { code: 'CHECKPOINT_CORRUPT' });
  }
  writeFileSync(log.checkpointPath, JSON.stringify({ version: 1, count: 3, headHash: GENESIS_HASH }));
  assert.equal(log.verify().code, 'CHECKPOINT_MISMATCH');
});

test('supports optional checkpoints and refuses to bypass an existing checkpoint on append', t => {
  const path = fixture(t);
  const log = createAuditLog(path, { checkpoint: false });
  const first = log.append(record);
  assert.equal(log.verify().checkpoint, null);
  assert.equal(log.verify({ requireCheckpoint: true }).code, 'CHECKPOINT_MISSING');
  assert.equal(createAuditLog(path, { checkpoint: false }).append(record).prevHash, first.entryHash);
  assert.throws(() => createAuditLog(path), { code: 'CHECKPOINT_MISSING' });
  const checkpointedPath = fixture(t);
  const checkpointed = createAuditLog(checkpointedPath);
  checkpointed.append(record);
  assert.throws(() => createAuditLog(checkpointedPath, { checkpoint: false }).append(record), {
    code: 'CHECKPOINT_REQUIRED',
  });
  unlinkSync(checkpointed.checkpointPath);
  assert.throws(() => checkpointed.append(record), { code: 'CHECKPOINT_MISSING' });
});

test('missing checkpoint prevents a truncated log prefix from being certified', t => {
  const { path, log, lines } = seeded(t);
  writeLines(path, lines.slice(0, -1));
  unlinkSync(log.checkpointPath);
  assert.throws(() => createAuditLog(path), { code: 'CHECKPOINT_MISSING' });
  assert.equal(log.verify().code, 'CHECKPOINT_MISSING');
  assert.throws(() => log.readEntries(), { code: 'CHECKPOINT_MISSING' });
  assert.equal(verifyAuditLog(path, { requireCheckpoint: true }).code, 'CHECKPOINT_MISSING');
  assert.deepEqual(readdirSync(dirname(path)), ['audit.jsonl']);

  writeFileSync(path, '');
  assert.equal(log.verify().code, 'CHECKPOINT_MISSING');
  assert.throws(() => log.readEntries(), { code: 'CHECKPOINT_MISSING' });
});

test('redacts metadata paths and rejects raw paths even with a matching entry hash', t => {
  const path = fixture(t);
  const log = createAuditLog(path);
  const paths = {
    principal: 'file:///home/private-user', session: '  /tmp/private-session', tool: '\\private-tool',
    callId: localPath, approvalId: '//local-test/private-approval',
  };
  const entry = log.append({ ...record, ...paths });
  for (const [key, value] of Object.entries(paths)) {
    const digest = createHash('sha256').update(value).digest('hex').slice(0, 16);
    assert.equal(entry[key], `redacted-path:${digest}`);
  }
  const contents = readFileSync(path, 'utf8');
  for (const fragment of ['private-user', 'private-session', 'private-tool', 'source-document.txt', 'private-approval']) {
    assert.ok(!contents.includes(fragment));
  }
  assert.equal(log.verify().ok, true);
  const { entryHash, ...payload } = entry;
  for (const [key, value] of Object.entries(paths)) {
    const tampered = { ...payload, [key]: value };
    writeLines(path, [JSON.stringify({ ...tampered, entryHash: computeEntryHash(tampered) })]);
    assert.equal(log.verify().code, 'INVALID_SCHEMA', key);
  }
});

test('redacts relative paths and paths in rule while preserving a simple namespaced tool', t => {
  const path = fixture(t);
  const log = createAuditLog(path);
  const paths = {
    principal: 'private/reports/source.txt', session: 'C:secret.txt', callId: 'private/token',
    approvalId: 'reports\\source', rule: '/private/rules/deny',
  };
  const entry = log.append({ ...record, ...paths, tool: 'namespace/tool' });
  assert.equal(entry.tool, 'namespace/tool');
  assert.equal(log.verify().ok, true);
  const contents = readFileSync(path, 'utf8');
  const { entryHash, ...payload } = entry;
  for (const [key, value] of Object.entries(paths)) {
    assert.match(entry[key], /^redacted-path:[a-f0-9]{16}$/);
    assert.ok(!contents.includes(JSON.stringify(value)), key);
    const raw = { ...payload, [key]: value };
    writeLines(path, [JSON.stringify({ ...raw, entryHash: computeEntryHash(raw) })]);
    assert.equal(verifyAuditLog(path).code, 'INVALID_SCHEMA', key);
  }
});

test('handles empty logs, local input errors, and an orphaned checkpoint', t => {
  const path = fixture(t);
  const missing = verifyAuditLog(path);
  assert.equal(missing.status, 'error');
  assert.equal(missing.code, 'READ_ERROR');
  assert.equal(verifyAuditLog(join(path, '..')).code, 'READ_ERROR');
  writeFileSync(path, '');
  const empty = verifyAuditLog(path);
  assert.equal(empty.count, 0);
  assert.equal(empty.firstSeq, null);
  assert.equal(empty.lastSeq, null);
  assert.equal(empty.headHash, GENESIS_HASH);
  const log = createAuditLog(path);
  log.append(record);
  unlinkSync(path);
  assert.throws(() => createAuditLog(path), { code: 'CHECKPOINT_MISMATCH' });
});

test('rejects checkpoint paths that overlap or alias the audit file or lock', t => {
  const path = fixture(t);
  const dir = dirname(path);
  const link = join(dir, 'alias');
  symlinkSync(dir, link, process.platform === 'win32' ? 'junction' : 'dir');
  for (const checkpointPath of [path, join(path, 'witness'), join(link, 'audit.jsonl'), path + '.lock',
    join(path + '.lock', 'witness'), join(link, 'audit.jsonl.lock'), path + '.pending']) {
    assert.equal(verifyAuditLog(path, { checkpointPath }).code, 'INVALID_PATH');
    assert.throws(() => createAuditLog(path, { checkpointPath }), { code: 'INVALID_PATH' });
  }
});

function cli(args) {
  const result = spawnSync(process.execPath, ['src/cli.mjs', 'verify-audit', ...args], {
    cwd: new URL('../', import.meta.url), encoding: 'utf8', timeout: 5000,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

function assertCliResult(args, status, code) {
  const result = cli(args);
  assert.equal(result.status, status, result.stderr);
  assert.equal(result.stderr, '');
  assert.equal(JSON.parse(result.stdout).code, code);
}

function assertCliError(args, code) {
  const result = cli(args);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  const error = JSON.parse(result.stderr);
  assert.deepEqual(Object.keys(error).sort(), ['code', 'error']);
  assert.equal(error.code, code);
  assert.ok(error.error);
}

test('verify-audit emits JSON results for valid logs, broken chains, and missing checkpoints', t => {
  const path = fixture(t);
  const checkpointPath = path + '.custom';
  const log = createAuditLog(path, { checkpointPath });
  log.append(record);
  const original = readFileSync(path, 'utf8');
  const args = [path, '--checkpoint', checkpointPath, '--require-checkpoint', '--json'];
  assertCliResult(args, 0, 'OK');
  assertCliResult([path], 0, 'OK');
  writeLines(path, [changeLine(original, { prevHash: 'a'.repeat(64) })]);
  assertCliResult(args, 2, 'CHAIN_BROKEN');
  writeFileSync(path, original);
  unlinkSync(checkpointPath);
  assertCliResult(args, 2, 'CHECKPOINT_MISSING');
});

test('verify-audit treats checkpoint read errors as input errors and corrupt JSON as integrity failure', t => {
  const path = fixture(t);
  createAuditLog(path, { checkpoint: false }).append(record);
  const checkpoint = path + '.checkpoint.json';
  mkdirSync(checkpoint);
  const result = verifyAuditLog(path);
  assert.equal(result.status, 'error');
  assert.equal(result.code, 'READ_ERROR');
  assertCliError([path], 'READ_ERROR');
  const corrupt = path + '.corrupt';
  writeFileSync(corrupt, '{');
  assertCliResult([path, '--checkpoint', corrupt], 2, 'CHECKPOINT_CORRUPT');
});

test('verify-audit emits JSON input errors and rejects UNC paths before reading', t => {
  const path = fixture(t);
  assertCliError([path], 'READ_ERROR');
  for (const args of [[], [path, path], [path, '--unknown'], [path, '--checkpoint'],
    [path, '--checkpoint', path, '--checkpoint=' + path]]) {
    assertCliError(args, 'INVALID_ARGUMENTS');
  }
  for (const network of ['//fixture.invalid/share/audit.jsonl', String.raw`\\?\UNC\fixture.invalid\share\audit.jsonl`]) {
    assertCliError([network], 'INVALID_PATH');
    assertCliError([path, '--checkpoint', network], 'INVALID_PATH');
    assert.throws(() => createAuditLog(network), { code: 'INVALID_PATH' });
  }
});

test('verify-audit subcommand help documents its options and exit codes', () => {
  for (const flag of ['--help', '-h']) {
    const result = cli([flag]);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');
    assert.match(result.stdout, /verify-audit.*--checkpoint.*--require-checkpoint.*--json/);
    assert.match(result.stdout, /^\s*0\s+audit log verified/m);
    assert.match(result.stdout, /^\s*2\s+audit integrity failure/m);
    assert.match(result.stdout, /^\s*1\s+invalid arguments/m);
  }
});
