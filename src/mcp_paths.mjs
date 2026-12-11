import { canonicalPath, localLinks, pathWithin } from './path_guard.mjs';

export function taintStorePaths(file) {
  if (file === undefined) return [];
  return [file, ...['.checkpoint.json', '.verified.json', '.pending.json', '.uncertain.json', '.lock']
    .map(suffix => file + suffix)];
}

/** Audit files and locks must stay separate from the host files they protect. */
export function assertAuditPathsDisjoint(audit, checkpoint, hostPaths) {
  const auditPaths = [audit, checkpoint ?? audit + '.checkpoint.json', audit + '.lock', audit + '.pending'];
  if (![...auditPaths, ...hostPaths].every(path => localLinks(path))) {
    throw Object.assign(new TypeError('Audit and host input paths must be local.'), { code: 'INVALID_PATH' });
  }
  const protectedPaths = hostPaths.map(path => canonicalPath(path));
  if (auditPaths.some(path => {
    const target = canonicalPath(path);
    return protectedPaths.some(input => pathWithin(target, input) || pathWithin(input, target));
  })) {
    throw Object.assign(new TypeError('Audit and host input paths must not overlap.'), { code: 'INVALID_PATH' });
  }
}
