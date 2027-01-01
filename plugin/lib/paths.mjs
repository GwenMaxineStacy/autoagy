// Modified by Gwen Stacy on 2026-12-31. See NOTICE.
import path from 'node:path';
const CASE_INSENSITIVE = process.platform === 'win32' || process.platform === 'darwin';
function comparable(p) {
  // A backslash is a literal filename character on POSIX.
  let normalized = path.normalize(p);
  if (normalized.endsWith(path.sep) && normalized !== path.parse(normalized).root) normalized = normalized.slice(0, -1);
  return CASE_INSENSITIVE ? normalized.toLowerCase() : normalized;
}

/** True when `child` equals `parent` or lies inside it. */
export function isWithin(child, parent) {
  if (!child || !parent) return false;
  const c = comparable(child);
  const p = comparable(parent);
  if (c === p) return true;
  const rel = path.relative(p, c);
  return rel !== '' && rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel);
}
