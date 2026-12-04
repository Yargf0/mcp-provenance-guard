#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { buffer } from 'node:stream/consumers';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { createGuard, loadTaintFileStore } from './index.mjs';
import { networkPath } from './path_guard.mjs';

const usage = `Usage: mcp-provenance-guard --config <path> [--call <path>] [--taint-store <path>]
       mcp-provenance-guard --help | -h

Evaluate a trusted host call envelope. Read the envelope from stdin when --call is omitted.
--config accepts JSON fields supported by the host config schema.
--taint-store supplies a local provenance store for the check.

Exit codes:
  0  allow (or help)
  2  ask (confirmation required)
  3  deny (call prohibited)
  1  invalid input (JSON error object on stderr)

Decisions are JSON on stdout. Confirmation consumption is scoped to the guard instance.
`;

const exitCodes = { allow: 0, ask: 2, deny: 3 };

class InputError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function parseOptions(argv) {
  try {
    const { values, tokens } = parseArgs({ args: argv, tokens: true, options: {
      config: { type: 'string' },
      call: { type: 'string' },
      'taint-store': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    } });
    const seen = new Set();
    for (const token of tokens) {
      if (token.kind !== 'option' || token.name === 'help') continue;
      if (seen.has(token.name)) throw new Error(`--${token.name} may only be specified once.`);
      seen.add(token.name);
    }
    return values;
  } catch (error) {
    throw new InputError('INVALID_ARGUMENTS', error.message);
  }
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

/** Evaluate one envelope with injected streams and return the exit code. */
export async function runCli(argv, { stdin, stdout, stderr }) {
  try {
    const options = parseOptions(argv);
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
    stderr.write(JSON.stringify({ error: error.message, code: error.code }) + '\n');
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
