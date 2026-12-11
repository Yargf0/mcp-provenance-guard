import test from 'node:test';
import assert from 'node:assert/strict';

const packageName = 'mcp-provenance-guard';

test('the package root exports the explicit ESM API', async () => {
  const sdk = await import('../src/index.mjs');
  assert.strictEqual(await import(packageName), sdk);
  const functions = [
    'createHostConfig', 'validateHostConfig', 'createGuard', 'checkToolCall', 'callDigest', 'issueConfirmation',
    'markTaint', 'openApprovalStore', 'createMcpMiddleware', 'createStdioMiddleware', 'createMcpStdioServer', 'decide',
    'applicableAsks', 'argSource',
    'canonicalPath', 'networkPath', 'pathWithin', 'loadTaintFileStore', 'saveTaintFileStore',
    'markTaintFileStoreUnknown', 'taintFileScopeKnown', 'taintFileTargetsKnown', 'pruneTaintFiles',
    'taintFileQuota', 'readTaintArtifact',
  ];
  assert.deepEqual(Object.keys(sdk).sort(), [...functions, 'LEGACY_HOST_CONFIG'].sort());
  for (const name of functions) assert.equal(typeof sdk[name], 'function', name);
  assert.equal(sdk.validateHostConfig(sdk.LEGACY_HOST_CONFIG), true);
});

test('package subpaths resolve to the same APIs as the root', async () => {
  const sdk = await import('../src/index.mjs');
  for (const [path, names] of Object.entries({
    'host-config': ['createHostConfig', 'validateHostConfig'],
    guard: ['createGuard', 'checkToolCall', 'markTaint'],
    'approval-store': ['openApprovalStore'],
    mcp: ['createMcpMiddleware', 'createStdioMiddleware'],
    'mcp-server': ['createMcpStdioServer'],
    'policy-core': ['decide', 'applicableAsks'],
    'taint-store': ['loadTaintFileStore', 'saveTaintFileStore'],
  })) {
    const module = await import(packageName + '/' + path);
    for (const name of names) {
      assert.equal(typeof module[name], 'function', name);
      assert.strictEqual(module[name], sdk[name], name);
    }
  }
});
