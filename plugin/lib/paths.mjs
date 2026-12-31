// Modified by Gwen Stacy on 2026-12-31. See NOTICE.
import path from 'node:path';
const CASE_INSENSITIVE = process.platform === 'win32' || process.platform === 'darwin';
function comparable(p) {
  const normalized = path.normalize(p).replace(/[\\/]+$/, '') || path.sep;
  return CASE_INSENSITIVE ? normalized.toLowerCase() : normalized;
}

/** True when `child` equals `parent` or lies inside it. */
export function isWithin(child, parent) {
  if (!child || !parent) return false;
  const c = comparable(child);
  const p = comparable(parent);
  if (c === p) return true;
  const rel = path.relative(p, c);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}
