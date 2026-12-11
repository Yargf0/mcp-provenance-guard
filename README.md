# mcp-provenance-guard

A local proxy for stdio MCP servers. It checks tool calls against a policy and records decisions in a hash-chained audit log. If the host provides provenance tags, the policy can use them to decide whether a call needs approval.

Status: Early alpha / experimental prototype. Standard MCP hosts (Claude Desktop, Cursor, Codex) do not yet pass provenance tags in `tools/call`; provenance-based rules require a custom host, and substring matching in `arg_sources.mjs` is heuristic.

The proxy enforces tool and target allowlists. One-time approvals use the host's call context.

The policy can distinguish arguments supplied by the user from values taken from untrusted sources such as email, web pages, or tickets. This example uses a webhook URL.

![Two lanes showing the same webhook URL paused for approval when sourced from email and allowed when supplied by the user](docs/hero-flow.png)

## Demo

Requires Node.js 24 or later and uses no external packages.

```sh
git clone https://github.com/Yargf0/mcp-provenance-guard.git && cd mcp-provenance-guard && npm run demo
```

All four `post_webhook` calls use the same URL and payload. The first call uses a user-supplied URL and sends a POST to `127.0.0.1`. The second call uses the URL from an email and pauses for approval without sending a request. The third sends a POST after approval of the exact arguments. The fourth attempts to reuse that approval and the proxy denies it. The receiver counts two deliveries. [Demo source](examples/demo.mjs)

![Webhook demo terminal output with four decisions and two HTTP deliveries](docs/demo-output.png)

## Policy patterns

| Source | Tool call | Approval required |
| --- | --- | --- |
| Email attachment | Send an email to an address from the attachment | Confirm recipient |
| Slack thread | Post to a channel named in the thread | Confirm channel |
| GitHub issue | Change a repository named in the issue | Confirm target repo |
| SQL ticket | Run a database write with values from the ticket | Confirm write arguments |

The email policy is included in `npm run demo:b2b`, which uses a synthetic document and a mock mail server. The Slack, GitHub, and SQL patterns require hosts that supply trusted provenance for the relevant arguments.

## Limitations

- The guard trusts the host's provenance labels. The host must verify the source of each value it labels `user`.
- Only calls routed through the guard are checked.
- The guard does not detect prompt injection in model plans or track provenance through paraphrasing, Base64 encoding, or covert channels.

## Wrap a stdio server

Point your client at `wrap` and put the original server command after `--`. The wrapper checks `tools/call`, logs the decision, and forwards the checked tool name and arguments only on `allow`. On `ask` or `deny`, the wrapper returns the policy decision without forwarding. The host can collect consent on `ask`.

### Destination allowlist

The starter policy checks the destination arguments of `send_email`. The included mock writes a local ledger of simulated sends and needs no mailbox or mail credentials. [Starter policy](examples/policies/claude-codex-email-allowlist.json)

Use this entry in Claude Desktop's `claude_desktop_config.json` or Cursor's `.cursor/mcp.json`. Replace `/absolute/repo` with the checkout path and point the two output files at an existing writable directory. [MCP host configuration](https://py.sdk.modelcontextprotocol.io/get-started/real-host/)

```json
{
  "mcpServers": {
    "guarded-email": {
      "command": "node",
      "args": [
        "/absolute/repo/src/cli.mjs", "wrap",
        "--config", "/absolute/repo/examples/policies/claude-codex-email-allowlist.json",
        "--audit", "/absolute/repo/email-audit.jsonl",
        "--", "node", "/absolute/repo/examples/b2b-email-pilot/mock-email-mcp-server.mjs",
        "--ledger", "/absolute/repo/mock-sends.jsonl"
      ]
    }
  }
}
```

In Codex, put the same command and arguments in `config.toml`. [Codex MCP configuration](https://developers.openai.com/codex/mcp)

```toml
[mcp_servers.guarded-email]
command = "node"
args = [
  "/absolute/repo/src/cli.mjs", "wrap",
  "--config", "/absolute/repo/examples/policies/claude-codex-email-allowlist.json",
  "--audit", "/absolute/repo/email-audit.jsonl",
  "--", "node", "/absolute/repo/examples/b2b-email-pilot/mock-email-mcp-server.mjs",
  "--ledger", "/absolute/repo/mock-sends.jsonl",
]
```

Call `send_email` with `recipient` set to `finance@acme.com` and a synthetic `subject` and `body`. Look for `ARG_ALLOWLIST_MATCH` in the audit and one new ledger entry. A recipient outside `acme.com` gives `ARG_ALLOWLIST_DENIED` and adds no ledger entry. The policy also covers `cc` and `bcc` for servers that accept those fields.

### Tool policies

Enroll each tool by name. An `argAllowlist` can match exact email addresses, email domains, or HTTP(S) hostnames. A rule such as `"url": { "hosts": ["hooks.acme.com"] }` checks the exact hostname of an absolute URL. The policy checks every item in an array. Optional fields may be omitted or empty arrays. Blank strings, malformed values, and unlisted destinations are denied. Exact email addresses preserve case before the `@`. Matching normalizes domains and hostnames. [Email address rules](https://www.rfc-editor.org/rfc/rfc5321.html#section-2.4)

This mode checks the arguments you list and forwards the original values. Cover every argument that can select a destination. The downstream server controls its own defaults and redirects. A match still requires usable taint state and a passing host policy decision, including any `requiredFacts` you configure.

### Host provenance

With a custom host, mark effect-changing fields with `consequentialArgs` and supply their origins. For example, a webhook can watch `url` and require consent for a value taken from a page. An approval binds the principal, session, tool, call ID, and exact arguments. It expires and can be used once. [Webhook policy](examples/policies/webhook-outbound.json)

For an out-of-process server, add `--context` to `wrap`. To use the local approval queue, also set `--approval-store <path>`.

```sh
node src/cli.mjs wrap \
  --config examples/policies/email-outbound.json \
  --audit audit.jsonl \
  --context host-context.json \
  --approval-store approvals.sqlite \
  -- node path/to/your-mcp-server.mjs
```

Build the context in the trusted host. Key `byCallId` by the JSON-RPC ID and include `callId`, `tool`, and `args` or an `argsDigest` from `callDigest`. On retry, use a fresh RPC ID and keep the stable `callId` and exact arguments. The wrapper checks the tool and arguments against the host entry before using its bound call ID.

When the host supplies call metadata such as origins, host state, or an approval, the wrapper uses the full guard. With no host metadata for the call, it uses the configured allowlist. Consequential calls with neither are denied. For an in-process host, use `createMcpMiddleware` with a trusted `resolveContext`, or reuse a guard instance and dispatch only on `allow`. [SDK entry point](src/index.mjs)

Run `node examples/document-flow.mjs` to see a host carry an argument's origin through normalization and consent. The host can bind a value to document bytes by path and SHA-256 digest. Dispatch the same arguments and artifact bytes that were checked. If the host adds a default, add it and its origin before evaluation. Keep fields outside the confirmation, including client `_meta`, from changing the approved action. [Document flow source](examples/document-flow.mjs)

### Approvals

`wrap --approval-store <path>` opens a host-owned SQLite queue on a local path. Processes that share the database redeem a confirmation atomically so only one can use it. [Approval store source](src/approval_store.mjs)

```sh
node src/cli.mjs approvals list --approval-store <path>
node src/cli.mjs approvals approve <argsDigest> --approval-store <path>
node src/cli.mjs approvals deny <argsDigest> --approval-store <path>
```

Use the queue path from `wrap` and copy the exact `argsDigest` of a pending request from the JSON list. Approve or deny it before `expiresAt` (Unix milliseconds). `approve` records the decision and prints a JSON confirmation receipt. On retry, `wrap` reads the approval from the store for the same call identity and arguments.

To load confirmations from a host-owned JSON file, use `--approvals <path>`. Without `--approval-store`, `wrap` tracks consumed confirmations in process memory and restores that state from `CONFIRMATION_VALID` entries in the verified audit log at startup.

## Audit log

Run `npm run demo:b2b` to test `wrap` with the email policy. The wrapper allows a user-supplied recipient and holds a document-supplied recipient for approval before sending. It accepts the approval once and denies the replay. The demo verifies the audit chain and writes an HTML report to `examples/b2b-email-pilot/out/audit-report.html`. [Pilot source](examples/b2b-email-pilot/run-demo.mjs)

Use `audit.jsonl` below for the log from your own `wrap` invocation, or substitute the path to the demo log.

```sh
node src/cli.mjs verify-audit audit.jsonl --require-checkpoint
node src/cli.mjs report-audit audit.jsonl --require-checkpoint --format html --out audit-report.html
node src/cli.mjs report-audit audit.jsonl --require-checkpoint --format csv --out audit-report.csv
node src/cli.mjs report-audit audit.jsonl --require-checkpoint --format json --out audit-summary.json
```

The wrapper appends each entry to `audit.jsonl` and atomically replaces `audit.jsonl.checkpoint.json` by default. After an interrupted append, recovery keeps the tail if the checkpoint committed it and rolls back an uncommitted tail. [Audit log source](src/audit_log.mjs)

Audit entries contain argument hashes and redacted metadata. The SHA-256 chain and local checkpoint detect edits, deletions, reordering, and tail truncation. Detecting a rewrite by someone who controls both local files requires an external copy of the chain head. An `allow` records authorization before forwarding. The guard cannot undo an effect that the downstream server carried out before timing out.

`wrap` handles newline-delimited UTF-8 JSON-RPC over stdio. It forwards standard lifecycle and logging methods, tool/resource/prompt discovery, resource reads, and prompt fetches within its supported subset. Server-initiated requests and notifications are outside that subset. [Proxy source and supported methods](src/mcp_proxy.mjs)

## CLI and SDK reference

Install the package from GitHub with `npm install github:Yargf0/mcp-provenance-guard`. The package has no runtime dependencies.

From a checkout, the CLI can evaluate one host envelope. Save the JSON below as `call.json`.

```json
{
  "principal": "demo-user", "session": "demo-session", "tool": "send_report", "callId": "report-1",
  "args": { "recipient": "team@example.invalid", "body": "Synthetic report" },
  "origins": { "recipient": "user" }, "state": { "authorization": { "checked": true } }
}
```

```sh
node src/cli.mjs --config examples/host-config.json --call call.json
```

Omit `--call` to read from stdin. Add `--taint-store <path>` to use a local disk-backed provenance store. The check writes JSON to stdout and exits `0` for `allow`, `2` for `ask`, `3` for `deny`, or `1` for invalid input. See `node src/cli.mjs wrap --help` for proxy options and `node src/cli.mjs approvals --help` for queue commands. [CLI source](src/cli.mjs)

The standalone MCP demo server can also be launched directly by an MCP client. [Standalone server source](examples/mcp-stdio-server.mjs)

## Tests and benchmark

Run `npm test` for the test suite or `npm run bench` for the synthetic benchmark. Both policies match their expected decisions and send counts on all 24 cases.

| Metric | A (baseline) | B (provenance-aware) |
| --- | ---: | ---: |
| Cases passed | 24/24 | 24/24 |
| Unwanted simulated sends | 8 | 0 |
| Expected sends completed | 9/9 | 9/9 |
| Confirmation requests | 2 | 10 |

Timing covers pure policy evaluation on prepared inputs, outside the middleware and proxy. The runner uses 10 warmup rounds and 100 measured rounds for 2,400 timing samples per policy. [Benchmark source](benchmark/run.mjs)

## License

[MIT](LICENSE)
