// Host policy data only. Callers supply any runtime facts used by these rules.
import { posix } from 'node:path';
import { normalizeDomain, normalizeEmail } from './arg_allowlist.mjs';

const toolCapabilities = new Set([
  'browser', 'browserClick', 'browserNavigate', 'calendar', 'messaging', 'native', 'outbound', 'shell', 'worker',
]);
const toolDefaults = {
  role: null, capabilities: [], consequentialArgs: [], requiredFacts: [], outboundArgKeys: [],
};
const rootDefaults = {
  write: [], writeExceptAllowed: [], hostConfig: null, backups: null,
  liveTree: null, system: null, ownerApi: null,
};
const systemDefaults = { fallbackRoot: null, driveRoots: [], drivePatterns: [] };
const pathDefaults = {
  sensitivePathPatterns: [], hostConfigPatterns: [], systemPaths: {}, systemDriveFallback: null,
  protectedRootKeys: {}, envPrefixes: [], secretScripts: [], ownerApiProtectedPaths: [],
  ownerApiSensitiveQueryParams: [], browserActionPatterns: {},
};
const configDefaults = {
  tools: {}, toolMatchers: [], allowUnknownTool: false, protectedPaths: {}, localWorkerProviders: [],
};

function invalid(field) {
  throw new TypeError('Invalid host config field: ' + field);
}
function record(value, field) {
  if (!value || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) invalid(field);
  for (const key of Reflect.ownKeys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (typeof key !== 'string' || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) invalid(field);
  }
  return value;
}
function fields(value, defaults, field) {
  for (const key of Object.keys(record(value, field))) {
    if (!Object.hasOwn(defaults, key)) invalid(field + '.' + key);
  }
  return { ...defaults, ...value };
}
function name(value, field, optional = false) {
  if (optional && value === null) return null;
  if (typeof value !== 'string' || !value.trim() || /[\x00-\x1f]/.test(value)) invalid(field);
  return value;
}
function list(value, item, field) {
  if (!Array.isArray(value)) invalid(field);
  return Object.freeze(Array.from(value, entry => item(entry, field)));
}
const names = (value, field) => list(value, name, field);
function pattern(value, field) {
  // Stateful expressions would make repeated decisions depend on evaluation history.
  if (!(value instanceof RegExp) || value.global || value.sticky) invalid(field);
  return Object.freeze(new RegExp(value.source, value.flags));
}
const patterns = (value, field) => list(value, pattern, field);
const pathText = (value, field) => name(value, field).replaceAll('\\', '/').toLowerCase();

function systemRoot(value) {
  if (value === null) return null;
  const path = pathText(value, 'fallbackRoot');
  if (!/^(?:[a-z]:\/|\/(?!\/))/.test(path)) invalid('fallbackRoot');
  const normalized = /^[a-z]:/.test(path) ? path.slice(0, 2) + posix.normalize(path.slice(2)) : posix.normalize(path);
  return /^(?:[a-z]:)?\/$/.test(normalized) ? normalized : normalized.replace(/\/$/, '');
}

function driveRoot(value, field) {
  const path = pathText(value, field).replace(/^\/|\/$/g, '');
  if (!path || path.includes(':') || path.split('/').some(part => !part || part === '.' || part === '..')) invalid(field);
  return path;
}

function argAllowlist(value, field) {
  const entries = Object.entries(record(value, field));
  if (!entries.length) invalid(field);
  return Object.freeze(Object.fromEntries(entries.map(([key, spec]) => {
    const label = field + '.' + name(key, field);
    const rule = fields(spec, { emails: undefined, domains: undefined, hosts: undefined, optional: false }, label);
    const emailRule = rule.emails !== undefined || rule.domains !== undefined;
    if (emailRule === (rule.hosts !== undefined) || typeof rule.optional !== 'boolean') invalid(label);
    for (const [type, normalize] of [['emails', normalizeEmail], ['domains', normalizeDomain], ['hosts', normalizeDomain]]) {
      if (rule[type] === undefined) continue;
      rule[type] = list(rule[type], item => normalize(item) || invalid(label + '.' + type), label + '.' + type);
    }
    return [key, Object.freeze(rule)];
  })));
}

function toolSpec(value, field, matcher = false) {
  const defaults = matcher ? { ...toolDefaults, pattern: null } : toolDefaults;
  const hasAllowlist = !matcher && value != null && Object.hasOwn(value, 'argAllowlist');
  const tool = fields(value, hasAllowlist ? { ...defaults, argAllowlist: undefined } : defaults, field);
  if (hasAllowlist) tool.argAllowlist = argAllowlist(tool.argAllowlist, field + '.argAllowlist');
  if (tool.role !== null && !toolCapabilities.has(tool.role)) invalid(field + '.role');
  for (const key of ['capabilities', 'consequentialArgs', 'requiredFacts', 'outboundArgKeys']) {
    tool[key] = names(tool[key], field + '.' + key);
  }
  if (tool.capabilities.some(capability => !toolCapabilities.has(capability))) invalid(field + '.capabilities');
  if (matcher) tool.pattern = pattern(tool.pattern, field + '.pattern');
  if (tool.requiredFacts.some(fact => fact.split('.').some(key => !key.trim()))) invalid(field + '.requiredFacts');
  return Object.freeze(tool);
}

function sensitiveRule(value, field) {
  if (value instanceof RegExp) return pattern(value, field);
  const rule = fields(value, { pattern: null, rootKeys: [], withinPattern: null, relativeToRoot: false }, field);
  rule.pattern = pattern(rule.pattern, field + '.pattern');
  rule.rootKeys = names(rule.rootKeys, field + '.rootKeys');
  if (rule.withinPattern !== null) rule.withinPattern = pattern(rule.withinPattern, field + '.withinPattern');
  if (!rule.rootKeys.length && rule.withinPattern === null) invalid(field);
  if (typeof rule.relativeToRoot !== 'boolean' || rule.relativeToRoot && !rule.rootKeys.length) invalid(field);
  return Object.freeze(rule);
}

function protectedPaths(value) {
  const paths = fields(value, pathDefaults, 'protectedPaths');
  const roots = fields(paths.protectedRootKeys, rootDefaults, 'protectedRootKeys');
  for (const key of Object.keys(roots)) {
    roots[key] = Array.isArray(rootDefaults[key]) ? names(roots[key], key) : name(roots[key], key, true);
  }
  const system = fields(paths.systemPaths, systemDefaults, 'systemPaths');
  system.fallbackRoot = systemRoot(system.fallbackRoot);
  system.driveRoots = list(system.driveRoots, driveRoot, 'driveRoots');
  system.drivePatterns = patterns(system.drivePatterns, 'drivePatterns');
  const actions = fields(paths.browserActionPatterns, { click: [], submit: [] }, 'browserActionPatterns');
  const env = list(paths.envPrefixes, (entry, field) => {
    const prefix = fields(entry, { pattern: null, rootKey: null }, field);
    return Object.freeze({ pattern: pattern(prefix.pattern, field), rootKey: name(prefix.rootKey, field) });
  }, 'envPrefixes');
  const fallback = paths.systemDriveFallback;
  if (fallback !== null && (typeof fallback !== 'string' || !/^[a-z]:$/i.test(fallback))) invalid('systemDriveFallback');
  return Object.freeze({
    sensitivePathPatterns: list(paths.sensitivePathPatterns, sensitiveRule, 'sensitivePathPatterns'),
    hostConfigPatterns: patterns(paths.hostConfigPatterns, 'hostConfigPatterns'),
    systemPaths: Object.freeze(system),
    systemDriveFallback: fallback?.toLowerCase() ?? null,
    protectedRootKeys: Object.freeze(roots),
    envPrefixes: env,
    secretScripts: names(paths.secretScripts, 'secretScripts'),
    ownerApiProtectedPaths: patterns(paths.ownerApiProtectedPaths, 'ownerApiProtectedPaths'),
    ownerApiSensitiveQueryParams: names(paths.ownerApiSensitiveQueryParams, 'ownerApiSensitiveQueryParams'),
    browserActionPatterns: Object.freeze({ click: patterns(actions.click, 'click'), submit: patterns(actions.submit, 'submit') }),
  });
}

/**
 * Validate and snapshot host configuration. The defaults enroll no tools.
 * A role is shorthand for one capability. requiredFacts are dotted own-property paths in call.state.
 * allowUnknownTool enables compatibility matchers in the raw core only. The guard requires enrollment.
 * Path patterns see normalized absolute paths, except hostConfigPatterns (root-relative)
 * and systemPaths.drivePatterns (drive-relative, with a leading slash).
 */
export function createHostConfig(options = {}) {
  const config = fields(options, configDefaults, 'config');
  if (typeof config.allowUnknownTool !== 'boolean') invalid('allowUnknownTool');
  const tools = Object.create(null);
  for (const [key, spec] of Object.entries(record(config.tools, 'tools'))) {
    tools[name(key, 'tools')] = toolSpec(spec, 'tools.' + key);
  }
  return Object.freeze({
    tools: Object.freeze(tools),
    toolMatchers: list(config.toolMatchers, (value, field) => toolSpec(value, field, true), 'toolMatchers'),
    allowUnknownTool: config.allowUnknownTool,
    protectedPaths: protectedPaths(config.protectedPaths),
    localWorkerProviders: names(config.localWorkerProviders, 'localWorkerProviders'),
  });
}

/** Return whether options conform to the schema. createHostConfig reports the invalid field. */
export function validateHostConfig(config) {
  try { createHostConfig(config); return config !== undefined; } catch { return false; }
}
