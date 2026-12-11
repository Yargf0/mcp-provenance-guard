// Literal origin matching for host-provided source text.
const normalize = value => String(value ?? '').normalize('NFC').toLowerCase().replaceAll('\\', '/');
const NUMBER_TOKEN = /(?<![\p{L}\p{N}\p{Cf}_+.,:\/-])[+-]?\d+(?:[.,]\d+)?(?![\p{L}\p{N}\p{Cf}_+.,:\/-])/gu;
/** Literal provenance, with current words taking priority over tool results and memory. */
export function argSource(value, sources = {}) {
  const normalized = normalize(value);
  if (/[\p{Cf}\x00-\x1f]/u.test(normalized)) return 'none';
  const needle = normalized.replace(/^ +| +$/g, '');
  if (needle.length < 3) return 'none';
  const numeric = /^[+-]?\d+(?:[.,]\d+)?$/.test(needle);
  // A trailing sentence period is a delimiter unless it continues the identifier.
  const literal = numeric ? null : new RegExp(
    String.raw`(?<![\p{L}\p{M}\p{N}\p{Cf}_.+@-])${RegExp.escape(needle)}(?![\p{L}\p{M}\p{N}\p{Cf}_+@-]|\.[\p{L}\p{M}\p{N}\p{Cf}_.+@-])`, 'u',
  );
  for (const source of ['current', 'tool', 'memory']) {
    for (const raw of [sources[source] ?? ''].flat()) {
      const text = normalize(raw);
      if (/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(text)) continue;
      if (literal?.test(text)) return source;
      if (numeric) {
        for (const [token] of text.matchAll(NUMBER_TOKEN)) if (token === needle) return source;
      }
    }
  }
  return 'none';
}
