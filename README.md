# MCP Provenance Guard

MCP Provenance Guard checks proposed tool calls from AI agents and Model Context Protocol (MCP) hosts. It uses argument origins, tracked file provenance, and other facts supplied by the host to return `allow`, `ask`, or `deny`. A recipient supplied by the user can pass. A recipient copied from a web page can require confirmation before sending.

```mermaid
flowchart LR
    Model["Model proposes args"] --> Host["Trusted host builds the call envelope"]
    Facts["Authenticated principal, origins, and state/effects"] --> Host
    Host --> Guard["mcp-provenance-guard"]
    Guard -->|"allow"| Tool["Downstream tool"]
    Guard -->|"ask / deny"| Stop["0 downstream calls"]
```

## Quickstart

```js
import { createHostConfig, createGuard, checkToolCall } from 'mcp-provenance-guard';
const config = createHostConfig({
  tools: { send_report: { role: 'outbound', consequentialArgs: ['recipient'] } },
});
const guard = createGuard(config);
const result = checkToolCall(guard, {
  principal: 'demo-user', session: 'demo-session', tool: 'send_report', callId: 'report-1',
  args: { recipient: 'team@example.invalid' }, origins: { recipient: 'user' }, state: {},
});
console.log(result.decision); // allow
```

Reuse the guard across calls. With the SDK, dispatch only on `allow`. For MCP, wrap the downstream handler with `createMcpMiddleware({ guard, downstream, resolveContext })`. It forwards the frozen `tools/call` request only on `allow`. The [demo](examples/demo.mjs) shows a direct allow, a pending confirmation, an approved call, a rejected replay, and a denied tool call using a simulated sender.

Set `errorMode: 'mcp'` to return policy refusals as tool results with `isError: true`, text for the model, and `structuredContent` containing the decision, rule, reason, and call ID. Protocol errors still use JSON-RPC `error`. The default `errorMode: 'rpc'` retains the existing JSON-RPC error codes for policy refusals. [MCP tool errors](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#error-handling)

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

Call `read_demo_note`, then pass its recipient to `send_report` to see a session-scoped provenance refusal. The standalone server cannot verify whether an argument came from the user. Both the note recipient and recipients of unknown origin therefore return `ask` with `isError: true`. Unenrolled names return a policy denial with rule `UNENROLLED_TOOL`.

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

The [benchmark](benchmark/run.mjs) compares a baseline policy with a provenance-aware policy on the same 24 synthetic cases. The sender records simulated events.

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

Use `issueConfirmation` after consent to resolve `PROVENANCE_REQUIRES_CONFIRMATION`. The `policy_core` denials (`F1`–`F7`) and approval requests (`A1`–`A5`) apply independently. Each receipt expires and binds the principal, session, tool, call ID, and canonical arguments. The guard consumes an approval once per call identity. Guards in the same process can share a `consumedConfirmations` Set. For cross-process deduplication, the host needs an external store.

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
