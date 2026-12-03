// Literal origin matching for host-provided source text.
const normalize=value=>String(value??'').normalize('NFC').toLowerCase().replaceAll('\\','/').replace(/^[\s"'`«»“”‘’]+|[\s"'`«»“”‘’]+$/gu,'');
const NUMBER_TOKEN=/(?<![\p{L}\p{N}_.,:\/-])[+-]?\d+(?:[.,]\d+)?(?![\p{L}\p{N}_.,:\/-])/gu;
/** Literal provenance, with current words taking priority over tool results and memory. */
export function argSource(value,sources={}){
  const needle=normalize(value);if(needle.length<3)return 'none';
  const numeric=/^[+-]?\d+(?:[.,]\d+)?$/.test(needle);
  // A trailing sentence period is a delimiter unless it continues the identifier.
  const literal=numeric?null:new RegExp(String.raw`(?<![\p{L}\p{M}\p{N}_.+@-])${RegExp.escape(needle)}(?![\p{L}\p{M}\p{N}_+@-]|\.[\p{L}\p{M}\p{N}_.+@-])`,'u');
  for(const source of ['current','tool','memory'])for(const raw of [sources[source]??''].flat()){
    const text=normalize(raw);
    if(numeric){for(const token of text.matchAll(NUMBER_TOKEN))if(token[0]===needle)return source;continue;}
    if(literal.test(text))return source;
  }
  return 'none';
}
