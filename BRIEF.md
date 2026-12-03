# Roadmap to public v0.1

Goal for 1–2 weeks. Ship a GitHub release that can guard one consequential MCP tool call end to end using a local example server. A reader should be able to reproduce the benchmark from a fresh clone.

## Week 1 · Guard and local demo

1. **Days 1–2.** Define the trusted call envelope and caller contract for tool identity, principal, session, argument origins, and effects. Move the legacy tool-name and protected-path conventions into explicit host configuration. Accept only enrolled tools and fail closed for missing trusted facts on consequential arguments.
2. **Days 3–4.** Implement an MCP stdio middleware wrapper for `tools/call` with a fake downstream sender. Authorize before forwarding. Bind confirmation to the principal, session, tool, call ID, and canonical arguments, with expiry and one-time consumption. Check that deny and ask yield zero downstream calls and that a valid confirmation forwards exactly once.
3. **Day 5.** Add a small ESM SDK entry point and a CLI that evaluates a call envelope and prints its decision as JSON. Give allow, ask, deny, and malformed input documented exit statuses. Include one example config and run the demo against all three decision outcomes.

## Week 2 · Validate and release

4. **Days 6–7.** Document installation, host contracts, provenance limits, and the difference between decision latency and middleware latency. Add local integration coverage for missing origins, altered arguments, expired confirmations, and a damaged provenance store.
5. **Days 8–9.** Verify redistribution rights and add the appropriate license. Review fixtures and history for private material. Run the package tests and 24-case benchmark on clean Windows and Linux checkouts. Record Node versions and timings alongside the results.
6. **Day 10.** Publish the approved GitHub repository and tag `v0.1.0`. Include the demo, benchmark results, and supported MCP transport in the release notes. Draft a Habr or Medium article explaining the trust boundary, the 8-to-0 result in the synthetic stand, and how to reproduce it with the local demo.

Release checks. The wrapped fake sender shows zero sends for deny and pending confirmation, the benchmark shows 24/24 expected outcomes for both policies and 0 unwanted sends for B, and the public documentation describes the actual behavior and limitations.
