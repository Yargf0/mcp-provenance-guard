#!/usr/bin/env node
import { randomUUID } from 'node:crypto';
import { closeSync, fsyncSync, openSync, realpathSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { buffer } from 'node:stream/consumers';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { approvalStorePaths, assertApprovalPathsDisjoint, openApprovalStore } from './approval_store.mjs';
import { sanitizeDiagnosticText, verifyAuditLog } from './audit_log.mjs';
import { generateAuditReport } from './audit_report.mjs';
import { createHostConfig } from './host_config.mjs';
import { createGuard, loadTaintFileStore } from './index.mjs';
import { assertAuditPathsDisjoint, taintStorePaths } from './mcp_paths.mjs';
import { createMcpProxy, loadHostContextProvider } from './mcp_proxy.mjs';
import { canonicalPath, localLinks, localPath, networkPath } from './path_guard.mjs';

const usage = `Usage: mcp-provenance-guard --config <path> [--call <path>] [--taint-store <path>]
       mcp-provenance-guard --help | -h

Evaluate a trusted host call envelope. Read the envelope from stdin when --call is omitted.
--config accepts JSON fields supported by the host config schema.
--taint-store supplies a local provenance store for the check.
See wrap --help for stdio proxy options, approvals --help for the local queue,
and report-audit --help for audit reporting.

Exit codes:
  0  allow (or help)
  2  ask (confirmation required)
  3  deny (call prohibited)
  1  invalid input (JSON error object on stderr)

Decisions are JSON on stdout. Confirmation consumption is scoped to the guard instance.
`;

const auditUsage = `Usage: mcp-provenance-guard verify-audit <file.jsonl> [--checkpoint <path>] [--require-checkpoint] [--json]
       mcp-provenance-guard verify-audit --help | -h

Verify a local audit log and its checkpoint when present.
--checkpoint supplies a custom path (default: <file.jsonl>.checkpoint.json).
--require-checkpoint fails verification when the checkpoint is missing.
--json prints the result as JSON, the default output format.

Exit codes:
  0  audit log verified (or help)
  2  audit integrity failure
  1  invalid arguments, path, or unreadable audit log (JSON error object on stderr)
`;

const reportUsage = `Usage: mcp-provenance-guard report-audit <file.jsonl> [--format html|json|csv] [--out <path>]
       [--checkpoint <path>] [--require-checkpoint] [--allow-tampered]
       mcp-provenance-guard report-audit --help | -h

--format selects HTML (default), JSON, or CSV.
--out atomically writes to an existing local directory. Omit it to write to stdout.
--checkpoint supplies a custom path (default: <file.jsonl>.checkpoint.json).
--require-checkpoint fails verification when the checkpoint is missing.
--allow-tampered reports the verified prefix after an integrity failure.
CSV contains event rows only. Integrity failures allowed in CSV are reported on stderr.

Exit codes:
  0  report generated (or help)
  2  audit integrity failure (JSON on stdout, no output file written)
  1  invalid arguments, format, path, read or write error (JSON on stderr)
`;

const wrapUsage = `Usage: mcp-provenance-guard wrap --config <policy.json> --audit <audit.jsonl>
       [--taint-store <path>] [--context <path>] [--approvals <path>] [--approval-store <path>]
       [--timeout-ms <ms>]
       [--error-mode mcp|rpc] [--audit-checkpoint <path> | --no-audit-checkpoint] -- <cmd> [args...]
       mcp-provenance-guard wrap --help | -h

Guard tools/call on a child MCP server over stdio and audit each policy decision.
--context and --approvals load host-owned provenance and confirmations on each tool call.
--approval-store enables a local approval queue and single-use redemption across processes.
--timeout-ms defaults to 30000. --error-mode defaults to mcp.
Audit checkpointing defaults to <audit.jsonl>.checkpoint.json.
Child arguments after -- are passed verbatim.

Exit codes:
  0  input completed (or help)
  1  invalid arguments, local paths, or unreadable host files (JSON error object on stderr)
`;

const approvalsUsage = `Usage: mcp-provenance-guard approvals list --approval-store <path>
       mcp-provenance-guard approvals approve|deny <argsDigest> --approval-store <path>
       mcp-provenance-guard approvals --help | -h

List approval requests as JSON and use the exact argsDigest from the list to approve or deny.
Requests are actionable until expiresAt (Unix milliseconds). Retry with the same call ID and arguments.
Approve writes to the store and prints a confirmation receipt as JSON.
`;

const exitCodes = { allow: 0, ask: 2, deny: 3 };

class InputError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function parseOptions(argv, options, allowPositionals = false) {
  try {
    const { values, tokens, positionals } = parseArgs({ args: argv, tokens: true, options, allowPositionals });
    const seen = new Set();
    for (const token of tokens) {
      if (token.kind !== 'option' || token.name === 'help') continue;
      if (seen.has(token.name)) throw new Error(`--${token.name} may only be specified once.`);
      seen.add(token.name);
    }
    return { values, positionals };
  } catch (error) {
    const safe = error.message.startsWith('--') && error.message.endsWith(' may only be specified once.')
      ? error.message
      : 'Invalid command-line arguments.';
    throw new InputError('INVALID_ARGUMENTS', safe);
  }
}

function runApprovals(argv, stdout) {
  const { values, positionals: [action, digest, ...extra] } = parseOptions(argv, {
    'approval-store': { type: 'string' },
    help: { type: 'boolean', short: 'h' },
  }, true);
  if (values.help) {
    stdout.write(approvalsUsage);
    return 0;
  }
  if (!values['approval-store'] || extra.length ||
      !(action === 'list' && digest === undefined ||
        ['approve', 'deny'].includes(action) && /^[a-f0-9]{64}$/.test(digest))) {
    throw new InputError('INVALID_ARGUMENTS', 'Expected approvals list, approve <argsDigest>, or deny <argsDigest> and --approval-store.');
  }
  try {
    const store = openApprovalStore(values['approval-store']);
    const result = action === 'list' ? store.list() : store.decide(digest, action === 'approve' ? 'approved' : 'denied');
    stdout.write(JSON.stringify(result) + '\n');
    return 0;
  } catch (error) {
    throw new InputError(error.code ?? 'APPROVAL_STORE_UNAVAILABLE', error.message);
  }
}

function runVerifyAudit(argv, stdout) {
  const { values, positionals } = parseOptions(argv, {
    checkpoint: { type: 'string' },
    'require-checkpoint': { type: 'boolean' },
    json: { type: 'boolean' },
    help: { type: 'boolean', short: 'h' },
  }, true);
  if (values.help) {
    stdout.write(auditUsage);
    return 0;
  }
  if (positionals.length !== 1 || !positionals[0].trim() || values.checkpoint?.trim() === '') {
    throw new InputError('INVALID_ARGUMENTS', 'Expected one audit log path and a nonempty --checkpoint path if supplied.');
  }
  const result = verifyAuditLog(positionals[0], {
    checkpointPath: values.checkpoint, requireCheckpoint: values['require-checkpoint'],
  });
  if (result.status === 'error') throw new InputError(result.code, result.message);
  stdout.write(JSON.stringify(result) + '\n');
  return result.ok ? 0 : 2;
}

function writeReportFile(path, output) {
  let temp;
  try {
    if (!localLinks(path)) throw new InputError('INVALID_PATH', 'The output path must be local.');
    const parent = localPath(realpathSync.native(dirname(path)));
    if (!parent) throw new InputError('INVALID_PATH', 'The output directory must be local.');
    const staging = join(parent, '.audit-report-' + randomUUID() + '.tmp');
    const fd = openSync(staging, 'wx', 0o600);
    temp = staging;
    try {
      writeFileSync(fd, output);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(temp, join(parent, basename(path)));
    temp = undefined;
  } catch (error) {
    if (error instanceof InputError) throw error;
    throw new InputError('WRITE_ERROR', 'Could not write the audit report.');
  } finally {
    if (temp) {
      try { unlinkSync(temp); } catch (error) {
        if (error?.code === 'EBUSY') {
          try { unlinkSync(temp); } catch {}
        }
      }
    }
  }
}

function runReportAudit(argv, stdout, stderr) {
  const { values, positionals } = parseOptions(argv, {
    format: { type: 'string', default: 'html' },
    out: { type: 'string' },
    checkpoint: { type: 'string' },
    'require-checkpoint': { type: 'boolean' },
    'allow-tampered': { type: 'boolean' },
    help: { type: 'boolean', short: 'h' },
  }, true);
  if (values.help) {
    stdout.write(reportUsage);
    return 0;
  }
  if (positionals.length !== 1 || !positionals[0].trim() ||
      values.checkpoint?.trim() === '' || values.out?.trim() === '') {
    throw new InputError('INVALID_ARGUMENTS', 'Expected one audit log path and nonempty paths for optional flags.');
  }
  if (!['html', 'json', 'csv'].includes(values.format)) {
    throw new InputError('INVALID_ARGUMENTS', 'Expected --format html, json, or csv.');
  }
  const file = positionals[0];
  const out = values.out === undefined ? undefined : localPath(values.out);
  if (out === null || (out && !localLinks(out))) {
    throw new InputError('INVALID_PATH', 'The output path must be local.');
  }
  const { report, output } = generateAuditReport(file, {
    format: values.format, checkpointPath: values.checkpoint, requireCheckpoint: values['require-checkpoint'],
    allowTampered: values['allow-tampered'],
  });
  const { integrity } = report;
  if (integrity.status === 'error') throw new InputError(integrity.code, integrity.message);
  if (!report.ok) {
    stdout.write(JSON.stringify(integrity) + '\n');
    return 2;
  }
  if (out) {
    const auditFile = localPath(file);
    const checkpoint = values.checkpoint === undefined ? auditFile + '.checkpoint.json' : localPath(values.checkpoint);
    const destination = canonicalPath(out);
    if ([auditFile, checkpoint, auditFile + '.lock'].some(path => canonicalPath(path) === destination)) {
      throw new InputError('INVALID_PATH', 'The output path must be distinct from the audit, checkpoint, and lock paths.');
    }
    writeReportFile(out, output);
  } else {
    stdout.write(output);
  }
  if (!integrity.ok && values.format === 'csv') {
    stderr.write(JSON.stringify({ warning: 'TAMPERED / UNVERIFIED', integrity }) + '\n');
  }
  return 0;
}

async function readJson(read, label) {
  let bytes;
  try {
    bytes = await read();
  } catch {
    throw new InputError('READ_ERROR', `Could not read ${label}.`);
  }
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new InputError('INVALID_JSON', `Expected UTF-8 JSON in ${label}.`);
  }
}

async function runWrap(argv, { stdin, stdout, stderr }) {
  const separator = argv.indexOf('--');
  const { values } = parseOptions(separator === -1 ? argv : argv.slice(0, separator), {
    config: { type: 'string' },
    audit: { type: 'string' },
    'taint-store': { type: 'string' },
    context: { type: 'string' },
    approvals: { type: 'string' },
    'approval-store': { type: 'string' },
    'timeout-ms': { type: 'string', default: '30000' },
    'error-mode': { type: 'string', default: 'mcp' },
    'audit-checkpoint': { type: 'string' },
    'no-audit-checkpoint': { type: 'boolean' },
    help: { type: 'boolean', short: 'h' },
  });
  if (values.help) {
    stdout.write(wrapUsage);
    return 0;
  }
  const [command, ...args] = separator === -1 ? [] : argv.slice(separator + 1);
  if (!command?.trim() || values.config === undefined || values.audit === undefined) {
    throw new InputError('INVALID_ARGUMENTS', 'Expected --config, --audit, and a child command after --.');
  }
  const timeoutMs = Number(values['timeout-ms']);
  if (!/^\d+$/.test(values['timeout-ms']) || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 ||
      !['mcp', 'rpc'].includes(values['error-mode']) ||
      (values['no-audit-checkpoint'] && values['audit-checkpoint'] !== undefined)) {
    throw new InputError('INVALID_ARGUMENTS', 'Invalid timeout, error mode, or checkpoint options.');
  }
  const paths = {};
  for (const key of ['config', 'audit', 'taint-store', 'context', 'approvals', 'approval-store', 'audit-checkpoint']) {
    if (values[key] === undefined) continue;
    const path = localPath(values[key]);
    if (!path || !localLinks(path)) throw new InputError('INVALID_PATH', `--${key} must use a local path.`);
    paths[key] = path;
  }
  const taintStorePath = paths['taint-store'];
  const approvalStore = paths['approval-store'];
  try {
    const protectedPaths = [
      ...[paths.config, paths.context, paths.approvals].filter(Boolean), ...taintStorePaths(taintStorePath),
    ];
    const approvalPaths = approvalStore === undefined ? [] : approvalStorePaths(approvalStore);
    assertApprovalPathsDisjoint(approvalPaths, protectedPaths);
    assertAuditPathsDisjoint(paths.audit, paths['audit-checkpoint'], [...protectedPaths, ...approvalPaths]);
  } catch (error) {
    throw new InputError(error.code, error.message);
  }
  const config = await readJson(async () => {
    if (!(await stat(paths.config)).isFile()) throw new TypeError('Expected a regular file');
    return readFile(paths.config);
  }, '--config file');
  try {
    createHostConfig(config);
  } catch (error) {
    throw new InputError('INVALID_HOST_CONFIG', error.message);
  }
  let resolveContext;
  try {
    resolveContext = loadHostContextProvider({ contextPath: paths.context, approvalsPath: paths.approvals });
  } catch (error) {
    throw new InputError(error.code ?? 'INVALID_CONTEXT', error.message);
  }
  let proxy;
  try {
    proxy = createMcpProxy({
      config, auditPath: paths.audit, auditCheckpointPath: paths['audit-checkpoint'],
      auditCheckpoint: !values['no-audit-checkpoint'], taintStorePath, approvalStore, resolveContext,
      command, args, timeoutMs, errorMode: values['error-mode'], input: stdin, output: stdout, stderr,
    });
  } catch (error) {
    throw new InputError(error.code ?? 'INVALID_ARGUMENTS', 'Could not configure the stdio proxy.');
  }
  const failure = await proxy.start();
  if (failure) throw new InputError(failure.code, failure.message);
  return 0;
}

/** Run a CLI command with injected streams. */
export async function runCli(argv, { stdin, stdout, stderr }) {
  try {
    if (argv[0] === 'approvals') return runApprovals(argv.slice(1), stdout);
    if (argv[0] === 'verify-audit') return runVerifyAudit(argv.slice(1), stdout);
    if (argv[0] === 'report-audit') return runReportAudit(argv.slice(1), stdout, stderr);
    if (argv[0] === 'wrap') return await runWrap(argv.slice(1), { stdin, stdout, stderr });
    const { values: options } = parseOptions(argv, {
      config: { type: 'string' },
      call: { type: 'string' },
      'taint-store': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    });
    if (options.help) {
      stdout.write(usage);
      return 0;
    }
    if (!options.config) throw new InputError('MISSING_CONFIG', 'A path is required for --config.');
    const storePath = options['taint-store'];
    if (options.call === '' || storePath === '') {
      throw new InputError('INVALID_ARGUMENTS', 'Paths for --call and --taint-store must be nonempty.');
    }
    const taintStorePath = storePath === undefined || networkPath(storePath) ? storePath : resolve(storePath);
    if (taintStorePath !== undefined && networkPath(taintStorePath)) {
      throw new InputError('INVALID_ARGUMENTS', '--taint-store must use a local path.');
    }

    const config = await readJson(() => readFile(options.config), '--config file');
    const taintState = taintStorePath === undefined ? undefined : loadTaintFileStore(taintStorePath);
    if (taintState?.status === 'empty') {
      throw new InputError('READ_ERROR', 'The --taint-store file and its sidecars are missing.');
    }
    let guard;
    try {
      // createGuard validates the host configuration through createHostConfig.
      guard = createGuard(config, { taintStorePath, taintState });
    } catch (error) {
      throw new InputError('INVALID_HOST_CONFIG', error.message);
    }
    const call = options.call === undefined
      ? await readJson(() => buffer(stdin), 'stdin')
      : await readJson(() => readFile(options.call), '--call file');
    const result = guard.checkToolCall(call);
    if (result.rule === 'INVALID_ENVELOPE') throw new InputError(result.rule, result.reason);
    stdout.write(JSON.stringify(result) + '\n');
    return exitCodes[result.decision];
  } catch (error) {
    if (!(error instanceof InputError)) throw error;
    stderr.write(JSON.stringify({ error: sanitizeDiagnosticText(error.message), code: error.code }) + '\n');
    return 1;
  }
}

function isEntrypoint(path) {
  if (!path) return false;
  try {
    return pathToFileURL(realpathSync(path)).href === import.meta.url;
  } catch {
    return false;
  }
}

if (isEntrypoint(process.argv[1])) {
  process.exitCode = await runCli(process.argv.slice(2), process);
}
