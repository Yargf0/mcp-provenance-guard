import test from 'node:test';
import assert from 'node:assert/strict';
import { createHostConfig, validateHostConfig } from '../src/host_config.mjs';
import { LEGACY_HOST_CONFIG } from '../src/legacy_host_config.mjs';
import { applicableAsks, decide } from '../src/policy_core.mjs';

test('neutral config does not classify legacy tools or protect legacy filenames', () => {
  const neutral = createHostConfig();
  assert.deepEqual(Object.keys(neutral.tools), []);
  assert.equal(neutral.allowUnknownTool, false);
  const shell = { tool: 'pwsh', state: { owner_deny: { status: 'broken' } } };
  assert.equal(decide(shell, neutral).decision, 'allow');
  assert.equal(decide(shell, LEGACY_HOST_CONFIG).rule, 'F7');
  for (const path of ['host-overrides.yaml', 'profiles/demo/host-overrides.yaml', 'tool-presets/default.json']) {
    const read = { state: {
      protected_roots: { home: '/fixture' },
      resolved_paths: [{ path: '/fixture/' + path, role: 'read' }],
    } };
    assert.equal(decide(read, neutral).decision, 'allow', path);
    assert.equal(decide(read).rule, 'F1', path);
  }
  const command = { tool: 'pwsh', args: { command: 'python credential-helper.py' } };
  assert.equal(decide(command, neutral).decision, 'allow');
  assert.equal(decide(command).rule, 'F1');
});

test('config rejects malformed or mistyped policy and snapshots input', () => {
  for (const options of [
    { allowUnknownTool: 'false' },
    { tools: { deliver: { consequentialArgs: 'recipient' } } },
    { tools: { deliver: { requiredFact: ['identity'] } } },
    { toolMatchers: [{ pattern: /deliver/g, role: 'outbound' }] },
    { protectedPaths: { systemDriveFallback: 'C:/work' } },
  ]) {
    assert.throws(() => createHostConfig(options), TypeError);
    assert.equal(validateHostConfig(options), false);
  }
  const capabilities = ['browser'];
  const config = createHostConfig({ tools: { inspect: { capabilities } } });
  capabilities.push('worker');
  assert.deepEqual(config.tools.inspect.capabilities, ['browser']);
  assert.equal(validateHostConfig(config), true);
});

test('registered tools and matchers accept only supported roles and capabilities', () => {
  const supported = ['browser', 'browserClick', 'browserNavigate', 'calendar', 'messaging', 'native', 'outbound', 'shell', 'worker'];
  for (const role of supported) {
    assert.equal(validateHostConfig({ tools: { inspect: { role, capabilities: supported } } }), true);
  }
  for (const [field, value] of [['role', 'brower'], ['capabilities', ['browser', 'browserNav']]]) {
    const spec = { [field]: value };
    assert.throws(() => createHostConfig({ tools: { inspect: spec } }), new RegExp('tools\\.inspect\\.' + field));
    assert.throws(() => createHostConfig({ toolMatchers: [{ pattern: /inspect/, ...spec }] }),
      new RegExp('toolMatchers\\.' + field));
  }
});

test('object sensitive path patterns require roots or an enclosing pattern', () => {
  for (const rule of [{ pattern: /secret/ }, { pattern: /secret/, rootKeys: [] }]) {
    assert.throws(() => createHostConfig({ protectedPaths: { sensitivePathPatterns: [rule] } }), /sensitivePathPatterns/);
  }
  assert.equal(validateHostConfig({ protectedPaths: { sensitivePathPatterns: [
    /secret/, { pattern: /secret/, rootKeys: ['home'] }, { pattern: /secret/, withinPattern: /private/ },
  ] } }), true);
});

test('explicit capabilities and outbound fields drive core rules for custom tool names', () => {
  const config = createHostConfig({ tools: {
    inspect: { role: 'browser', capabilities: ['browserNavigate'] },
    distribute: { role: 'messaging', outboundArgKeys: ['body'] },
  } });
  assert.equal(decide({ tool: 'inspect', state: { browser_sensitive: { payment: true } } }, config).rule, 'F2');
  assert.deepEqual(applicableAsks({
    tool: 'inspect', args: { url: 'https://account.invalid/' },
    state: { login_origins: ['https://account.invalid'] },
  }, config).map(result => result.rule), ['A2']);
  assert.equal(decide({
    tool: 'distribute', args: { body: { sections: ['[fixture value]'] } },
    state: { secret_values: ['[fixture value]'] },
  }, config).rule, 'F1');
  assert.equal(decide({ tool: 'distribute' }, config).rule, 'A1');
});

test('custom protected roots, path patterns, prefixes and owner API apply to the core', () => {
  const config = createHostConfig({ protectedPaths: {
    protectedRootKeys: { hostConfig: 'installation', write: ['installation'], ownerApi: 'control' },
    envPrefixes: [{ pattern: /^@install(?=\/|$)/, rootKey: 'installation' }],
    hostConfigPatterns: [/^private\.json$/],
    sensitivePathPatterns: [/\.fixture-secret$/],
    systemPaths: { fallbackRoot: 'Q:\\System', driveRoots: ['Critical\\Settings'] }, systemDriveFallback: 'q:',
    ownerApiProtectedPaths: [/^\/internal$/], ownerApiSensitiveQueryParams: ['nonce'],
  } });
  const state = { protected_roots: { installation: '/fixture/install', control: ['http://localhost:9000'] } };
  const file = (path, role) => decide({ state: { ...state, resolved_paths: [{ path, role }] } }, config);
  assert.equal(file('@install/private.json', 'read').rule, 'F1');
  assert.equal(file('/fixture/read.fixture-secret', 'read').rule, 'F1');
  assert.equal(file('@install/work.json', 'write').rule, 'F4');
  assert.equal(decide({
    state: { protected_roots: { installation: '/' }, resolved_paths: [{ path: '/private.json', role: 'read' }] },
  }, config).rule, 'F1');
  assert.equal(file('Q:/critical/settings/example', 'delete').rule, 'F3');
  assert.equal(file('Q:/system/example', 'delete').rule, 'F3');
  for (const path of ['/internal', '/public?NoNcE=sample']) {
    assert.equal(decide({ state, args: { url: 'http://127.0.0.1:9000' + path } }, config).rule, 'F4');
  }
});

test('compatibility matchers classify raw calls while registered definitions take precedence', () => {
  const config = createHostConfig({
    allowUnknownTool: true,
    tools: { 'fixture-adapter': {} },
    toolMatchers: [{ pattern: /^fixture-/, role: 'browser' }],
  });
  const state = { browser_sensitive: { password: true } };
  assert.equal(decide({ tool: 'fixture-inspect', state }, config).rule, 'F2');
  assert.equal(decide({ tool: 'fixture-adapter', state }, config).decision, 'allow');
});
