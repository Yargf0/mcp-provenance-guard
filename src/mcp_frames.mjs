export function validRequestId(id, method) {
  return typeof id === 'string' || (method === 'tools/call' ? Number.isSafeInteger(id) : Number.isFinite(id));
}

export function callIdFromRequestId(id) {
  if (typeof id === 'number') return String(id);
  // Reserve leading quotes for encoded strings and keep numeric IDs in decimal form.
  if (!id.trim() || id.startsWith('"') || /^-?\d+$/.test(id) || /[\x00-\x1f]/.test(id)) return JSON.stringify(id);
  return id;
}

/** Split byte streams without retaining more than one bounded partial frame. */
export async function* readStdioFrames(input, maxLineBytes, flushLast = true) {
  let partial = Buffer.alloc(0);
  let length = 0;
  let oversized = false;
  for await (const chunk of input) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    let start = 0;
    while (start < bytes.length) {
      const newline = bytes.indexOf(0x0a, start);
      const end = newline === -1 ? bytes.length : newline;
      const piece = bytes.subarray(start, end);
      if (piece.length > maxLineBytes - length) oversized = true;
      if (newline !== -1) {
        yield { line: oversized ? null : length ? Buffer.concat([partial.subarray(0, length), piece]) : piece };
        length = 0;
        oversized = false;
      } else if (!oversized) {
        const required = length + piece.length;
        if (required > partial.length) {
          const next = Buffer.allocUnsafe(Math.min(maxLineBytes, Math.max(required, partial.length * 2)));
          partial.copy(next, 0, 0, length);
          partial = next;
        }
        piece.copy(partial, length);
        length = required;
      }
      start = end + 1;
    }
  }
  if (flushLast && (length || oversized)) yield { line: oversized ? null : partial.subarray(0, length) };
}
