import { realpathSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

function contains(root: string, target: string): boolean {
  const path = relative(root, target);
  return path === '' || (path !== '..' && !path.startsWith('..' + sep) && !isAbsolute(path));
}

/** The real path of `path`: its nearest existing ancestor through `realpath`, then the rest of the names unchanged. */
function realNearest(path: string): string {
  const rest: string[] = [];
  let probe = path;
  for (;;) {
    try {
      return join(realpathSync.native(probe), ...rest);
    } catch (error) {
      const code = (error as { code?: string }).code;
      const parent = dirname(probe);
      if ((code !== 'ENOENT' && code !== 'ENOTDIR') || parent === probe) throw error;
      rest.unshift(basename(probe));
      probe = parent;
    }
  }
}

/**
 * P-4a (A-58, fix r1 B1, B2): true when `path` lies inside the second copy at `copyRoot`: lexically, or after
 * resolving the nearest existing ancestor of `path` and the copy root through `realpath` (a link or a junction into
 * the copy counts). Nothing is created or written. A staging path of an in-place read must be outside the copy.
 */
export function insideCopy(copyRoot: string, path: string): boolean {
  const root = resolve(copyRoot);
  const target = resolve(path);
  if (contains(root, target)) return true;
  return contains(realpathSync.native(root), realNearest(target));
}
