import { isIPv4 } from 'node:net';
import { domainToASCII } from 'node:url';

export const argAllowlistMode = Symbol('argument allowlist');

const controls = /[\p{Cc}\p{Cf}]/u;

function trimmed(value) {
  return typeof value === 'string' && !controls.test(value) ? value.trim() : '';
}

export function normalizeDomain(value) {
  const domain = trimmed(value);
  if (!/^[\p{L}\p{M}\p{N}.-]+$/u.test(domain)) return '';
  const ascii = domainToASCII(domain).toLowerCase();
  // The URL parser expands numeric aliases that other destination parsers may read differently.
  if (isIPv4(ascii) && ascii !== domain) return '';
  return ascii.length <= 253 && ascii.split('.').every(label =>
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ? ascii : '';
}

export function normalizeEmail(value) {
  const email = trimmed(value);
  const at = email.indexOf('@');
  if (at < 1 || at > 64) return '';
  const local = email.slice(0, at);
  const domain = normalizeDomain(email.slice(at + 1));
  if (!domain || /\s/u.test(email) || local.length + domain.length > 253 ||
      !/^[a-z0-9!#$%&'*+\-/=?^_`{|}~]+(?:\.[a-z0-9!#$%&'*+\-/=?^_`{|}~]+)*$/i.test(local)) return '';
  return local + '@' + domain;
}

function urlHost(value) {
  const url = trimmed(value);
  const authority = /^https?:\/\/([^/?#:]+)(?::\d+)?(?:[/?#]|$)/i.exec(url);
  if (!authority || /[\s\\]/u.test(url) || /%(?![\da-f]{2})/i.test(url)) return '';
  const host = normalizeDomain(authority[1]);
  const parsed = URL.parse(url);
  return parsed?.hostname === host ? host : '';
}

export function checkArgAllowlist(allowlist, args) {
  for (const [key, rule] of Object.entries(allowlist)) {
    const value = Object.hasOwn(args, key) ? args[key] : undefined;
    const values = Array.isArray(value) ? value : value === undefined ? [] : [value];
    if (!values.length && rule.optional) continue;
    if (values.length && values.every(item => {
      if (rule.hosts) {
        const host = urlHost(item);
        return host !== '' && rule.hosts.includes(host);
      }
      const email = normalizeEmail(item);
      return email !== '' && (rule.emails?.includes(email) || rule.domains?.includes(email.slice(email.indexOf('@') + 1)));
    })) continue;
    return {
      decision: 'deny', rule: 'ARG_ALLOWLIST_DENIED',
      reason: `Argument "${key}" must contain a valid destination permitted by the allowlist.`,
    };
  }
  return { decision: 'allow', rule: 'ARG_ALLOWLIST_MATCH', reason: 'Arguments match the destination allowlist.' };
}
