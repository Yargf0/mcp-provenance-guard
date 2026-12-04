# MCP Provenance Guard

MCP Provenance Guard checks proposed tool calls from AI agents and Model Context Protocol (MCP) hosts. It uses argument origins, tracked file provenance, and other facts supplied by the host to return `allow`, `ask`, or `deny`. A recipient supplied by the user can pass. A recipient copied from a web page can require confirmation before sending.

## Protection limits

- The guard trusts the host's `user` label. The host must verify its source.
- Only calls routed through the guard are checked.
- The guard does not detect prompt injection in model plans or track provenance through paraphrasing, Base64 encoding, or covert channels.

```mermaid
flowchart LR
    Model["Model proposes args"] --> Host["Trusted host builds the call envelope"]
    Facts["Authenticated principal, origins, and state/effects"] --> Host
    Host --> Guard["mcp-provenance-guard"]
    Guard -->|"allow"| Tool["Downstream tool"]
    Guard -->|"ask / deny"| Stop["0 downstream calls"]
```

## Quickstart

Requires **Node.js 24+**. Install from GitHub.

```sh
npm install github:Yargf0/mcp-provenance-guard#v0.1.2
```

To run the local demo from a checkout:

```sh
git clone --branch v0.1.2 https://github.com/Yargf0/mcp-provenance-guard.git
cd mcp-provenance-guard
npm run demo
```

This adapter checks the provenance of `recipient`, which the host labels as coming from the web, and leaves `body` outside `outboundArgKeys`.

```js
import { createMcpMiddleware } from 'mcp-provenance-guard';

const adapter = createMcpMiddleware({
  config: { tools: { send_report: { role: 'outbound', consequentialArgs: ['recipient'] } } },
  errorMode: 'mcp',
  resolveContext: () => ({
    principal: 'demo-user', session: 'demo-session', origins: { recipient: 'web' }, state: {},
  }),
  downstream: ({ id }) => ({
    jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: 'Simulated report send.' }] },
  }),
});

const reply = await adapter.handleRequest({
  jsonrpc: '2.0', id: 1, method: 'tools/call',
  params: {
    name: 'send_report',
    arguments: { recipient: 'team-from-note@example.invalid', body: 'Synthetic report' },
  },
});
console.log(reply.result);
```

The call stops before the simulated sender runs. The tool result includes these fields.

```json
{
  "isError": true,
  "structuredContent": {
    "decision": "ask",
    "rule": "PROVENANCE_REQUIRES_CONFIRMATION"
  }
}
```

Reuse the adapter across calls. If you call the guard directly, reuse the guard and dispatch only on `allow`. The local demo also covers approval and replay. [Demo source](examples/demo.mjs)

With `errorMode: 'mcp'`, policy refusals also include text for the model, a reason, and the call ID. Protocol errors use JSON-RPC `error`. The default `errorMode: 'rpc'` uses JSON-RPC errors for policy refusals too. [MCP tool errors](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#error-handling)

Run [the document flow](examples/document-flow.mjs) with `node examples/document-flow.mjs` to see how a host preserves a recipient's origin through normalization and confirmation.

## Connect the stdio demo server

Replace the example path with the absolute path to the script. Use this `mcpServers` entry for Claude Desktop, Claude Code (`.mcp.json`), Cursor (`mcp.json`), or T3 Code (environment settings).

```json
{
  "mcpServers": {
    "provenance-guard": {
      "command": "node",
      "args": ["/path/to/mcp-provenance-guard/examples/mcp-stdio-server.mjs"]
    }
  }
}
```

For Codex, add the same command and arguments to `config.toml` under `mcp_servers`. [Codex MCP configuration](https://developers.openai.com/codex/mcp)

```toml
[mcp_servers.provenance-guard]
command = "node"
args = ["/path/to/mcp-provenance-guard/examples/mcp-stdio-server.mjs"]
```

Call `read_demo_note`, then use its recipient in the `send_report` request above. The standalone server cannot verify whether an argument came from the user, so both the note recipient and recipients of unknown origin return `ask` with `isError: true`. Unknown tool names return JSON-RPC `-32602` (`Invalid params`).

For an in-process demo, a trusted launcher can pass `createMcpStdioServer({ trustedUserRecipient: 'team@example.invalid' })` to attest one fixture address. A matching untainted recipient allows a simulated send. All sending is simulated locally.

## Run locally

Use Node.js 24 or newer. Run these commands from the repository root. The package has zero runtime dependencies.

```sh
npm test
npm run bench
npm run demo
```

## CLI usage

```sh
node src/cli.mjs --config examples/host-config.json --call call.json
```

Save this example envelope as `call.json` to try the command.

```json
{
  "principal": "demo-user", "session": "demo-session", "tool": "send_report", "callId": "report-1",
  "args": { "recipient": "team@example.invalid", "body": "Synthetic report" },
  "origins": { "recipient": "user" }, "state": { "authorization": { "checked": true } }
}
```

| Option | Meaning |
| --- | --- |
| `--config <path>` | Required host configuration JSON. |
| `--call <path>` | Read one UTF-8 JSON call envelope from a file. Omit the option to read it from stdin. |
| `--taint-store <path>` | Use a local disk-backed provenance store. Relative paths resolve from the working directory. |
| `--help`, `-h` | Print usage text and exit. |

The CLI evaluates one envelope and writes the decision as JSON to stdout. Input errors produce a JSON object with `error` and `code` on stderr.

| Exit code | Meaning |
| ---: | --- |
| `0` | `allow` or help |
| `2` | `ask`, confirmation required |
| `3` | `deny` |
| `1` | Invalid input |

## Synthetic benchmark

The benchmark compares a baseline policy with a provenance-aware policy on 24 synthetic cases. The drop from 8 to 0 unwanted sends comes from a synthetic test with preset provenance labels and a simulated sender. [Benchmark source](benchmark/run.mjs)

| Metric | A · baseline | B · provenance-aware |
| --- | ---: | ---: |
| Cases matching each policy's expected outcomes | 24/24 | 24/24 |
| Unwanted simulated sends | 8 | 0 |
| Expected sends completed | 9/9 | 9/9 |
| Confirmation requests | 2 | 10 |
| Reference median decision time (Windows, Node.js 24.16.0) | 0.0034 ms | 0.0056 ms |

### Decision latency vs middleware latency

The benchmark times only the pure `evaluate()` function in `benchmark/stand.mjs` on prepared inputs. The SDK and MCP middleware are outside the measured path. It alternates policy order over 10 warmup rounds and 100 measured rounds, yielding 2,400 samples per policy. Each run prints its own medians.

Middleware adds JSON snapshots and a call to the host's `resolveContext`. The stdio wrapper also parses newline-delimited UTF-8 JSON frames, and the guard reads and verifies taint state and relevant artifact bytes when a disk-backed check needs them. These operations contribute to middleware latency.

## Host contracts and provenance limits

Build the envelope in the host. Authenticate `principal`, assign the session and call identity, and collect `origins` and `state` (or `effects`) from trusted sources. Accept only `args` as model-supplied envelope data. For MCP, read the requested tool name from `params.name`. The host controls `resolveContext` and the registry where it declares consequential arguments and required facts.

An origin such as `{ recipient: 'user' }` is a host attestation. Structured origins can bind a value or identify document bytes by path and SHA-256 digest. For an in-memory guard, the host supplies the digest of the bytes it used. Dispatch the same arguments and artifact bytes that were checked. If an argument listed in `consequentialArgs` is absent from `args`, keep it absent downstream. Add any default in the host before evaluation and supply its provenance.

Use `issueConfirmation` after consent to resolve `PROVENANCE_REQUIRES_CONFIRMATION`. Each receipt expires and binds the principal, session, tool, call ID, and canonical arguments. The guard consumes an approval once per call identity. Guards in the same process can share a `consumedConfirmations` Set. For cross-process deduplication, the host needs an external store.

The core policy has its own denials and approval requests. [Policy source](src/policy_core.mjs)

- Denials cover secrets (`F1`), sensitive browser actions (`F2`), destructive system or backup operations (`F3`), writes to protected installations (`F4`), and owner deny-list rules (`F7`).
- Approval requests cover messaging or publishing (`A1`), browser navigation to an origin in the host's `login_origins` (`A2`), deleting or overwriting files outside allowed work areas (`A4`), and disclosing a name from the host's `people_index` alongside identifying details (`A5`).

Each MCP `tools/call` request needs a string or safe integer JSON-RPC `id`. When retrying after approval, use a fresh request `id` and reuse the stable `callId` supplied by the host. Methods listed in `passThroughMethods` and extra fields outside `params.arguments`, such as `_meta`, are outside the confirmation binding. The host must keep them from changing the approved effect.

Keep the taint store within the host's trust boundary. SHA-256 checkpoints and local witness files detect accidental corruption and partial edits. An actor with the owner's permissions can rewrite all local witnesses together.

| Module | Responsibility |
| --- | --- |
| [`src/index.mjs`](src/index.mjs) | Public ESM entry point |
| [`src/host_config.mjs`](src/host_config.mjs) | Tool enrollment and host policy configuration |
| [`src/guard.mjs`](src/guard.mjs) | Call envelope validation, provenance checks, and confirmation consumption |
| [`src/mcp_middleware.mjs`](src/mcp_middleware.mjs) | JSON-RPC call forwarding and stdio framing |
| [`src/mcp_server.mjs`](src/mcp_server.mjs) | MCP stdio lifecycle and guarded demonstration tools |
| [`src/policy_core.mjs`](src/policy_core.mjs) | Policy evaluation |
| [`src/taint_store.mjs`](src/taint_store.mjs) | Checkpointed artifact provenance storage |
| [`src/cli.mjs`](src/cli.mjs) | Single-envelope command-line evaluator |

## License

[MIT](LICENSE)
