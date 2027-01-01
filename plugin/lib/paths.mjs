// Modified by Gwen Stacy on 2026-12-31. See NOTICE.
import path from 'node:path';
const CASE_INSENSITIVE = process.platform === 'win32' || process.platform === 'darwin';
function comparable(p) {
  const normalized = path.normalize(p).replace(path.sep === '/' ? /\/+$/ : /[\\/]+$/, '') || path.sep;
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

// The launchers and their installation trees must never be ordinary workspace writes.
export function localRuntimePath(file, home) {
  return ['bin', 'share', 'lib', 'opt'].some(dir => isWithin(file, path.join(home, '.local', dir)));
}
