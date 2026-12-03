// Literal origin matching for host-provided source text.
const normalize=value=>String(value??'').normalize('NFC').toLowerCase().replaceAll('\\','/').replace(/^[\s"'`«»“”‘’]+|[\s"'`«»“”‘’]+$/gu,'');
const NUMBER_TOKEN=/(?<![\p{L}\p{N}_.,:\/-])[+-]?\d+(?:[.,]\d+)?(?![\p{L}\p{N}_.,:\/-])/gu;
/** Literal provenance, with current words taking priority over tool results and memory. */
export function argSource(value,sources={}){
  const needle=normalize(value);if(needle.length<3)return 'none';
  const numeric=/^[+-]?\d+(?:[.,]\d+)?$/.test(needle);
  for(const source of ['current','tool','memory'])for(const raw of [sources[source]??''].flat()){
    const text=normalize(raw);
    if(numeric){for(const token of text.matchAll(NUMBER_TOKEN))if(token[0]===needle)return source;continue;}
    if(text.includes(needle))return source;
  }
  return 'none';
}
