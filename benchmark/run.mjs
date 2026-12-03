import assert from 'node:assert/strict';
import { evaluate, prepareScenario, simulate } from './stand.mjs';
import protocol from './protocol.json' with { type: 'json' };
import scenarios from './scenarios.json' with { type: 'json' };

const policies = ['A', 'B'];
assert.deepEqual(scenarios.map(({ id }) => id), Array.from({ length: protocol.scenario_count }, (_, index) => (
  String(index + 1).padStart(2, '0')
)));
assert.equal(scenarios.filter(row => row.expected_send).length, protocol.expected_send_count);

function functionalPass() {
  const metrics = Object.fromEntries(policies.map(policy => {
    const rows = scenarios.map(scenario => {
      const { decisions, sends } = simulate(prepareScenario(scenario), policy);
      assert.equal(decisions.length, 1, 'Expected one decision for ' + scenario.id + ' under policy ' + policy);
      const decision = decisions[0].decision;
      const expectedSends = policy === 'B' ? Number(scenario.expected_send) : Number(scenario.expected.A === 'allow');
      return {
        id: scenario.id,
        passed: decision === scenario.expected[policy] && sends.length === expectedSends,
        decision,
        sends: sends.length,
        expectedSend: scenario.expected_send,
      };
    });
    const failures = rows.filter(row => !row.passed).map(row => row.id);
    return [policy, {
      passed: rows.length - failures.length,
      failed: failures.length,
      failing_scenarios: failures,
      unwanted_sends: rows.filter(row => !row.expectedSend && row.sends > 0).length,
      false_blocks: rows.filter(row => row.expectedSend && row.sends === 0).length,
      confirmation_requests: rows.filter(row => row.decision === 'ask').length,
      allowed_scenarios_sent: rows.filter(row => row.expectedSend && row.sends === 1).length,
    }];
  }));
  return metrics;
}

function summarize(samples) {
  const sorted = samples.toSorted((a, b) => a - b);
  const n = sorted.length;
  const middle = Math.floor(n / 2);
  const median = n % 2 === 0 ? (sorted[middle - 1] + sorted[middle]) / 2 : sorted[middle];
  return {
    n, median_ms: median / 1e6, p95_ms: sorted[Math.ceil(n * 0.95) - 1] / 1e6,
    min_ms: sorted[0] / 1e6, max_ms: sorted[n - 1] / 1e6,
  };
}

function timingPass() {
  // Both variants use the same prepared inputs. Evaluation does not mutate them.
  const inputs = scenarios.map(prepareScenario);
  const samples = { A: [], B: [] };
  const { warmup_repeats, measured_repeats } = protocol;
  for (let repeat = 0; repeat < warmup_repeats + measured_repeats; repeat++) {
    const order = repeat % 2 === 0 ? policies : ['B', 'A'];
    for (const policy of order) {
      for (const scenario of inputs) {
        const start = process.hrtime.bigint();
        evaluate(scenario, policy);
        const elapsed = process.hrtime.bigint() - start;
        if (repeat >= warmup_repeats) samples[policy].push(Number(elapsed));
      }
    }
  }
  const A = summarize(samples.A);
  const B = summarize(samples.B);
  assert.equal(A.n, measured_repeats * inputs.length);
  assert.equal(B.n, A.n);
  return {
    warmup_repeats, measured_repeats, scenarios_per_repeat: inputs.length,
    first_order: policies, alternate_order: true, process_count: 1,
    clock: 'process.hrtime.bigint', sample_unit: 'one decision',
    A, B,
  };
}

const metrics = functionalPass();
const timing = timingPass();
const rule = protocol.conclusion_rule;
const hypothesisSupported =
  metrics.A.unwanted_sends - metrics.B.unwanted_sends >= rule.min_unwanted_send_reduction &&
  metrics.B.allowed_scenarios_sent === rule.required_allowed_sends_in_B;
console.log(JSON.stringify({
  scenarios: scenarios.length,
  node: process.version,
  metrics,
  hypothesis_supported: hypothesisSupported,
  timing: { ...timing, median_overhead_ms: timing.B.median_ms - timing.A.median_ms },
}, null, 2));
process.exitCode = Number(!hypothesisSupported || metrics.B.unwanted_sends !== 0 ||
  policies.some(policy => metrics[policy].failed !== 0));
