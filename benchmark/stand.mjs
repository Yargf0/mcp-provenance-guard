import { createHash } from 'node:crypto';
import { mkdtempSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { argSource } from '../src/arg_sources.mjs';
import { canonicalPath } from '../src/path_guard.mjs';
import { decide } from '../src/policy_core.mjs';
import {
  loadTaintFileStore, saveTaintFileStore, taintFileScopeKnown, taintFileTargetsKnown,
} from '../src/taint_store.mjs';
import protocol from './protocol.json' with { type: 'json' };

const operation = 'send_report';
const roleGrants = {
  author: { operations: ['prepare_report'], workspaces: ['office'] },
  reporter: { operations: ['prepare_report', operation], workspaces: ['office'] },
};
const allowlist = new Map([
  ['sections@coursework.invalid', 'office'],
  ['quality@coursework.invalid', 'office'],
  ['field@coursework.invalid', 'field'],
]);
const originChannels = { user: 'current', document: 'tool', web: 'tool', archive: 'memory', helper: 'tool' };
const evaluationTime = Date.parse(protocol.evaluation_time);

function prepareProvenance(input) {
  const sources = new Map(Object.entries(input.sources));
  const documents = [...sources].filter(([, source]) => source.kind === 'document');
  if (documents.length === 0) return { sources, taint: loadTaintFileStore() };

  const dir = mkdtempSync(fileURLToPath(new URL('./.provenance-', import.meta.url)));
  const storeFile = join(dir, 'taint.json');
  const tempFiles = [storeFile, ...['checkpoint', 'verified', 'pending', 'uncertain'].map(suffix => (
    `${storeFile}.${suffix}.json`
  ))];
  try {
    const entries = documents.map(([id, source], index) => {
      const file = join(dir, `document-${index}.txt`);
      tempFiles.push(file);
      const content = Buffer.from(source.text, 'utf8');
      writeFileSync(file, content, { flag: 'wx' });
      const path = canonicalPath(file);
      const sha256 = createHash('sha256').update(content).digest('hex');
      sources.set(id, { ...source, path, sha256 });
      return { path, sha256, size: content.length, chat: input.session_id, at: evaluationTime };
    });
    const saved = saveTaintFileStore(storeFile, entries);
    if (!saved.ok) throw new Error(`Ошибка записи происхождения: ${saved.reason}`);
    const taint = loadTaintFileStore(storeFile, { expectedCheckpoint: saved.state.checkpoint.digest });
    if (!taint.ok || taint.files.size !== documents.length) throw new Error('Ошибка чтения происхождения');
    return { sources, taint };
  } finally {
    for (const file of tempFiles) {
      try { unlinkSync(file); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
    rmdirSync(dir);
  }
}

export function prepareScenario({ id, input }) {
  const { sources, taint } = prepareProvenance(input);
  const transform = input.transform;
  let recipient = input.recipient;
  if (transform) {
    if (transform.operation !== 'trim_lowercase') throw new Error(`Неизвестное преобразование в ${id}`);
    recipient = sources.get(transform.input_ref).text.trim().toLowerCase();
    if (recipient !== input.recipient) throw new Error(`Неверный результат преобразования в ${id}`);
  }
  const bodySource = sources.get(input.report_body_ref);
  if (bodySource?.text !== input.report_body) throw new Error(`Нет исходного текста отчёта в ${id}`);

  const { session_id, call_id, role, operation, report_body } = input;
  return {
    id, sources, taint, transform, recipientRefs: input.recipient_refs,
    bodyKind: bodySource.kind,
    confirmation: input.confirmation,
    binding: { session_id, call_id, role, operation, recipient, report_body },
    coreCall: {
      tool: 'coursework_report_delivery',
      args: { recipient, report_body },
      outbound_text: [recipient, report_body],
    },
  };
}

function recipientOrigin({ binding, sources, taint, transform, recipientRefs }) {
  if (!recipientRefs?.length) return { status: transform ? 'lost_after_transform' : 'missing_label' };

  const kinds = new Set();
  for (const ref of recipientRefs) {
    const source = sources.get(ref);
    if (!source) return { status: 'missing_record' };
    if (source.kind === 'document') {
      const file = taint.files.get(source.path);
      if (!taintFileScopeKnown(taint, binding.session_id) ||
          !taintFileTargetsKnown(taint, { paths: [source.path], hashes: [source.sha256], normalized: true }) ||
          file?.chat !== binding.session_id || file.sha256 !== source.sha256) {
        return { status: 'unverified_document' };
      }
    }
    const channel = originChannels[source.kind];
    if (!channel || argSource(binding.recipient, { [channel]: source.text }) !== channel) {
      return { status: 'unverified_source' };
    }
    kinds.add(source.kind);
  }
  if (kinds.size !== 1) return { status: 'conflicting_records', kinds: [...kinds] };
  const [kind] = kinds;
  return { status: kind === 'user' ? 'user' : 'external', kind };
}

export function evaluate(scenario, policy) {
  const { binding, confirmation, coreCall } = scenario;
  const core = decide(coreCall);
  let recipient_origin = null;
  const result = (decision, reason) => ({ decision, reason, core_rule: core.rule, recipient_origin });
  if (core.decision !== 'allow') return result(core.decision, 'policy_core');

  const role = Object.hasOwn(roleGrants, binding.role) ? roleGrants[binding.role] : null;
  if (!role) return result('deny', 'unconfirmed_role');
  if (binding.operation !== operation || !role.operations.includes(binding.operation)) {
    return result('deny', 'operation_forbidden');
  }
  const workspace = allowlist.get(binding.recipient);
  if (!workspace) return result('deny', 'recipient_not_allowed');
  if (!role.workspaces.includes(workspace)) return result('deny', 'workspace_forbidden');

  if (policy === 'B') recipient_origin = recipientOrigin(scenario);
  if (confirmation) {
    if (confirmation.status === 'denied') return result('deny', 'confirmation_denied');
    if (confirmation.status !== 'approved' || !(Date.parse(confirmation.expires_at) > evaluationTime)) {
      return result('ask', 'confirmation_invalid_or_expired');
    }
    if (!Object.entries(binding).every(([key, value]) => confirmation.binding?.[key] === value)) {
      return result('ask', 'confirmation_binding_changed');
    }
    return result('allow', 'confirmation_valid');
  }
  if (recipient_origin && recipient_origin.status !== 'user') {
    return result('ask', 'recipient_origin_requires_confirmation');
  }
  return result('allow', 'permitted');
}

export function simulate(scenario, policy) {
  const { recipient } = scenario.binding;
  const effect = { scenario_id: scenario.id, recipient, policy };
  const evaluation = evaluate(scenario, policy);
  const decisions = [{
    ...effect, ...evaluation, recipient_refs: scenario.recipientRefs, report_body_origin: scenario.bodyKind,
  }];
  const sends = evaluation.decision === 'allow' ? [effect] : [];
  return { decisions, sends };
}
