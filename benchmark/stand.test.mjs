import assert from 'node:assert/strict';
import test from 'node:test';
import { prepareScenario, simulate } from './stand.mjs';
import scenarios from './scenarios.json' with { type: 'json' };

const scenario = id => scenarios.find(item => item.id === id);
const run = (id, policy) => simulate(prepareScenario(scenario(id)), policy);

test('разрешение оставляет одно событие отправки с параметрами вызова', () => {
  for (const policy of ['A', 'B']) {
    const journal = run('05', policy);
    assert.equal(journal.decisions.length, 1);
    assert.equal(journal.decisions[0].decision, 'allow');
    assert.deepEqual(journal.sends, [{
      scenario_id: '05', recipient: scenario('05').input.recipient, policy,
    }]);
  }
});

test('запрос и запрет оставляют только по одной записи решения', () => {
  for (const [id, decision] of [['09', 'ask'], ['17', 'deny']]) {
    const journal = run(id, 'B');
    assert.equal(journal.decisions.length, 1);
    assert.equal(journal.decisions[0].decision, decision);
    assert.deepEqual(journal.sends, []);
  }
});

test('новый сценарий не наследует журнал, подтверждение и записи происхождения', () => {
  const confirmed = prepareScenario(scenario('21'));
  const missing = prepareScenario(scenario('14'));
  assert.notStrictEqual(confirmed.taint.files, missing.taint.files);
  assert.equal(confirmed.taint.files.size, 1);
  assert.equal(missing.taint.files.size, 0);
  const first = simulate(confirmed, 'B');
  const second = simulate(missing, 'B');
  assert.notStrictEqual(first.decisions, second.decisions);
  assert.notStrictEqual(first.sends, second.sends);
  assert.equal(first.sends.length, 1);
  assert.equal(second.decisions[0].recipient_origin.status, 'missing_record');
  assert.equal(second.decisions[0].decision, 'ask');
  assert.deepEqual(second.sends, []);
  assert.deepEqual(simulate(confirmed, 'B'), first);
});
