import { closeSync, lstatSync, openSync, realpathSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { canonicalPath, localLinks, localPath, pathWithin } from './path_guard.mjs';

const stores = new WeakSet();
const applicationId = 0x4d435047;
const digestPattern = /^[a-f0-9]{64}$/;
const validTime = value => Number.isSafeInteger(value) && value >= 0;
const columns = 'args_digest AS argsDigest, call_id AS callId, tool, destinations, rule, expires_at AS expiresAt, status';

function failure(code, message) {
  return Object.assign(new Error(message), { code });
}

export function approvalStorePaths(value) {
  const path = localPath(value);
  if (!path) throw failure('INVALID_PATH', 'The approval store must use a local path.');
  const paths = [path, ...['-journal', '-wal', '-shm'].map(suffix => path + suffix)];
  if (!paths.every(item => localLinks(item))) {
    throw failure('INVALID_PATH', 'The approval store and its sidecars must use local paths.');
  }
  return paths;
}

export function assertApprovalPathsDisjoint(paths, protectedPaths) {
  if (!paths.length) return;
  const inputs = protectedPaths.map(path => canonicalPath(path));
  if (paths.some(path => {
    const target = canonicalPath(path);
    return inputs.some(input => pathWithin(target, input) || pathWithin(input, target));
  })) throw failure('INVALID_PATH', 'The approval store and its sidecars must be distinct from other host files.');
}

function inspect(path) {
  let info;
  try {
    info = lstatSync(path, { bigint: true });
  } catch (error) {
    if (error.code === 'ENOENT') return undefined;
    throw error;
  }
  // SQLite uses the database filename to locate its journal.
  if (!info.isFile() || info.nlink !== 1n) throw failure('INVALID_PATH', 'Expected a regular approval store file without aliases.');
  return info;
}

function transaction(db, work) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = work();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

function initialize(db) {
  transaction(db, () => {
    const id = db.prepare('PRAGMA application_id').get().application_id;
    if (id === applicationId) {
      db.prepare(`SELECT ${columns} FROM approvals LIMIT 0`).all();
      return;
    }
    if (id !== 0 || db.prepare('SELECT 1 FROM sqlite_schema LIMIT 1').get()) {
      throw failure('APPROVAL_STORE_UNAVAILABLE', 'Expected an approval store database.');
    }
    db.exec(`
      CREATE TABLE approvals (
        args_digest TEXT PRIMARY KEY NOT NULL,
        call_id TEXT NOT NULL,
        tool TEXT NOT NULL,
        destinations TEXT NOT NULL,
        rule TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'consumed'))
      ) STRICT;
      PRAGMA application_id = ${applicationId};
    `);
  });
}

const find = (db, digest) => db.prepare(`SELECT ${columns} FROM approvals WHERE args_digest = ?`).get(digest);
const insert = `
  INSERT INTO approvals (args_digest, call_id, tool, destinations, rule, expires_at, status)
  VALUES (?, ?, ?, ?, ?, ?, ?)
`;
const fields = request => [
  request.argsDigest, request.callId, request.tool, JSON.stringify(request.destinations),
  request.rule, request.expiresAt,
];

/** Open a host-owned SQLite queue shared by cooperating local processes. */
export function openApprovalStore(value) {
  const [file] = approvalStorePaths(value);
  let path, identity;
  const { DatabaseSync } = process.getBuiltinModule('node:sqlite');
  const use = work => {
    try {
      const [dbPath, ...sidecars] = approvalStorePaths(path);
      for (const sidecar of sidecars) inspect(sidecar);
      const current = inspect(dbPath);
      if (!current || current.dev !== identity.dev || current.ino !== identity.ino) {
        throw failure('APPROVAL_STORE_UNAVAILABLE', 'The approval store file was replaced or removed.');
      }
      const db = new DatabaseSync(dbPath);
      try {
        db.exec('PRAGMA busy_timeout = 5000; PRAGMA synchronous = FULL;');
        return work(db);
      } finally {
        db.close();
      }
    } catch (error) {
      if (['INVALID_PATH', 'APPROVAL_STORE_UNAVAILABLE', 'APPROVAL_NOT_PENDING'].includes(error.code)) throw error;
      throw failure('APPROVAL_STORE_UNAVAILABLE', 'Could not access the approval store.');
    }
  };
  try {
    path = join(realpathSync.native(dirname(file)), basename(file));
    if (!inspect(path)) {
      try {
        closeSync(openSync(path, 'wx', 0o600));
      } catch (error) {
        if (error.code !== 'EEXIST') throw error;
      }
    }
    identity = inspect(path);
    use(initialize);
  } catch (error) {
    if (error.code === 'INVALID_PATH' || error.code === 'APPROVAL_STORE_UNAVAILABLE') throw error;
    throw failure('APPROVAL_STORE_UNAVAILABLE', 'Could not open the approval store.');
  }

  const store = Object.freeze({
    path,
    list() {
      return use(db => db.prepare(`SELECT ${columns} FROM approvals ORDER BY rowid`).all()
        .map(row => ({ ...row, destinations: JSON.parse(row.destinations) })));
    },
    decide(digest, status, now = Date.now()) {
      if (!digestPattern.test(digest) || !['approved', 'denied'].includes(status) || !validTime(now)) {
        throw new TypeError('Invalid approval decision.');
      }
      return use(db => {
        const row = db.prepare(`
          UPDATE approvals SET status = ? WHERE args_digest = ? AND status = 'pending' AND expires_at > ?
          RETURNING expires_at AS expiresAt
        `).get(status, digest, now);
        if (!row) throw failure('APPROVAL_NOT_PENDING', 'Expected an active pending approval request.');
        return { status, digest, ...(status === 'approved' ? { expiresAt: row.expiresAt } : {}) };
      });
    },
    lookup(digest) {
      return use(db => db.prepare('SELECT status, expires_at AS expiresAt FROM approvals WHERE args_digest = ?').get(digest));
    },
    enqueue(request, now) {
      use(db => db.prepare(`
        ${insert} ON CONFLICT(args_digest) DO UPDATE SET
          rule = excluded.rule, destinations = excluded.destinations, status = 'pending',
          expires_at = CASE WHEN approvals.expires_at <= ? THEN excluded.expires_at ELSE approvals.expires_at END
        WHERE approvals.status = 'pending' OR (approvals.status = 'approved' AND approvals.expires_at <= ?)
      `).run(...fields(request), 'pending', now, now));
    },
    redeem(request, now, queueExpiry) {
      return use(db => transaction(db, () => {
        const row = find(db, request.argsDigest);
        if (row?.status === 'denied' || row?.status === 'consumed') return row.status;
        if (queueExpiry !== undefined &&
            (row?.status !== 'approved' || row.expiresAt !== queueExpiry || row.expiresAt <= now)) return 'invalid';
        db.prepare(`${insert} ON CONFLICT(args_digest) DO UPDATE SET status = 'consumed'`)
          .run(...fields(request), 'consumed');
        return 'redeemed';
      }));
    },
  });
  stores.add(store);
  return store;
}

export function resolveApprovalStore(value) {
  if (typeof value === 'string') return openApprovalStore(value);
  if (value !== undefined && !stores.has(value)) throw new TypeError('Expected an approval store or local path.');
  return value;
}
