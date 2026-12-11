import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { saveTaintFileStore } from '../src/taint_store.mjs';

const root = new URL('../', import.meta.url);
const config = 'examples/host-config.json';
const call = {
  principal: 'fixture-user', session: 'fixture-session', callId: 'report-1', tool: 'send_report',
  args: { recipient: 'team@example.invalid', body: 'Synthetic report' },
  origins: { recipient: 'user' }, state: { authorization: { checked: true } },
};

function cli(args, input = JSON.stringify(call)) {
  const result = spawnSync(process.execPath, ['src/cli.mjs', ...args], {
    cwd: root, encoding: 'utf8', input, timeout: 5000,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

function fixture(t, contents) {
  const dir = mkdtempSync(fileURLToPath(new URL('.taint-store-cli-', root)));
  const path = join(dir, 'fixture.json');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  if (contents !== undefined) writeFileSync(path, contents);
  return path;
}

function assertDecision(result, status, decision, rule) {
  assert.equal(result.status, status, result.stderr);
  assert.equal(result.stderr, '');
  const reply = JSON.parse(result.stdout);
  assert.equal(reply.decision, decision);
  assert.equal(reply.rule, rule);
  assert.ok(reply.reason);
}

function assertInputError(result, code) {
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stdout, '');
  const reply = JSON.parse(result.stderr);
  assert.deepEqual(Object.keys(reply).sort(), ['code', 'error']);
  assert.equal(reply.code, code);
  assert.equal(typeof reply.error, 'string');
  assert.ok(reply.error);
}

test('CLI reads stdin and exits 0 for allow', () => {
  assertDecision(cli(['--config', config]), 0, 'allow', 'ALLOW');
});

test('CLI reads --call in preference to stdin and exits 2 for ask', t => {
  const path = fixture(t, JSON.stringify({ ...call, origins: { recipient: 'web' } }));
  assertDecision(cli(['--config', config, '--call', path], 'invalid stdin'),
    2, 'ask', 'PROVENANCE_REQUIRES_CONFIRMATION');
});

test('CLI exits 3 for deny and prints the guard decision', () => {
  assertDecision(cli(['--config', config], JSON.stringify({ ...call, tool: 'unenrolled' })),
    3, 'deny', 'UNENROLLED_TOOL');
});

test('CLI loads a healthy --taint-store and fails closed on corruption', t => {
  const path = fixture(t, JSON.stringify({ version: 1, files: [] }));
  const args = ['--config', config, '--taint-store', path];
  assertDecision(cli(args), 0, 'allow', 'ALLOW');
  writeFileSync(path, '{');
  assertDecision(cli(args), 3, 'deny', 'TAINT_UNAVAILABLE');
});

test('CLI resolves a relative --taint-store against the working directory', t => {
  const path = fixture(t, JSON.stringify({ version: 1, files: [] }));
  const args = ['--config', config, '--taint-store', './' + relative(fileURLToPath(root), path)];
  assertDecision(cli(args), 0, 'allow', 'ALLOW');
  writeFileSync(path, '{');
  assertDecision(cli(args), 3, 'deny', 'TAINT_UNAVAILABLE');
});

test('CLI reports an explicitly missing --taint-store', t => {
  const path = fixture(t);
  assertInputError(cli(['--config', config, '--taint-store', path]), 'READ_ERROR');
});

test('CLI recovers a missing taint-store file from verified sidecars', t => {
  const path = fixture(t);
  assert.equal(saveTaintFileStore(path, []).ok, true);
  unlinkSync(path);
  assertDecision(cli(['--config', config, '--taint-store', path]), 0, 'allow', 'ALLOW');
  unlinkSync(path + '.checkpoint.json');
  assertDecision(cli(['--config', config, '--taint-store', path]), 3, 'deny', 'TAINT_UNAVAILABLE');
});

test('CLI rejects a network --taint-store as invalid input', () => {
  for (const path of ['//fixture.invalid/share/taint.json', String.raw`\\?\UNC\fixture.invalid\share\taint.json`]) {
    assertInputError(cli(['--config', config, '--taint-store', path]), 'INVALID_ARGUMENTS');
  }
});

test('CLI reports malformed call JSON and invalid envelopes on stderr', () => {
  assertInputError(cli(['--config', config], '{'), 'INVALID_JSON');
  assertInputError(cli(['--config', config], '{}'), 'INVALID_ENVELOPE');
});

test('CLI reports invalid host config JSON and schema on stderr', t => {
  const path = fixture(t, '{');
  assertInputError(cli(['--config', path]), 'INVALID_JSON');
  writeFileSync(path, JSON.stringify({ tools: [] }));
  assertInputError(cli(['--config', path]), 'INVALID_HOST_CONFIG');
});

test('CLI reports absent config, unreadable files and unknown flags on stderr', t => {
  const missing = fixture(t);
  assertInputError(cli([]), 'MISSING_CONFIG');
  assertInputError(cli(['--config', missing]), 'READ_ERROR');
  assertInputError(cli(['--config', config, '--call', missing]), 'READ_ERROR');
  assertInputError(cli(['--config', config, '--unknown']), 'INVALID_ARGUMENTS');
  assertInputError(cli(['--config', config, '--call']), 'INVALID_ARGUMENTS');
});

test('CLI rejects repeated path flags in both argument forms', t => {
  const path = fixture(t, JSON.stringify(call));
  assertInputError(cli(['--config', config, '--config=' + config]), 'INVALID_ARGUMENTS');
  for (const flag of ['--call', '--taint-store']) {
    assertInputError(cli(['--config', config, flag, path, flag + '=' + path]), 'INVALID_ARGUMENTS');
  }
});

test('CLI help documents inputs and exit codes and exits 0', () => {
  for (const flag of ['--help', '-h']) {
    const result = cli([flag], 'invalid stdin');
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');
    assert.match(result.stdout, /--config.*--call.*--taint-store/);
    assert.match(result.stdout, /^\s*0\s+allow/m);
    assert.match(result.stdout, /^\s*2\s+ask/m);
    assert.match(result.stdout, /^\s*3\s+deny/m);
    assert.match(result.stdout, /^\s*1\s+invalid input/m);
  }
});

test('runCli accepts injected streams and returns an exit code', async () => {
  const { runCli } = await import('../src/cli.mjs');
  let stdout = '';
  let stderr = '';
  const status = await runCli(['--config', config], {
    stdin: Readable.from([JSON.stringify(call)]),
    stdout: { write: text => { stdout += text; } },
    stderr: { write: text => { stderr += text; } },
  });
  assertDecision({ status, stdout, stderr }, 0, 'allow', 'ALLOW');
});

test('approval CLI validates the request ID, pending state and local store path', t => {
  const path = fixture(t);
  const flags = ['--approval-store', path];
  const help = cli(['approvals', '--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /approve\|deny <argsDigest>/);
  const list = cli(['approvals', 'list', ...flags]);
  assert.equal(list.status, 0, list.stderr);
  assert.deepEqual(JSON.parse(list.stdout), []);
  assertInputError(cli(['approvals', 'approve', 'call-id', ...flags]), 'INVALID_ARGUMENTS');
  assertInputError(cli(['approvals', 'approve', 'f'.repeat(64), ...flags]), 'APPROVAL_NOT_PENDING');
  assertInputError(cli(['approvals', 'deny', 'f'.repeat(64), ...flags]), 'APPROVAL_NOT_PENDING');
  assertInputError(cli(['approvals', 'list', '--approval-store', '//fixture.invalid/share/queue']), 'INVALID_PATH');
});
