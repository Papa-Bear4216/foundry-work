import { realpathSync, statSync } from 'node:fs';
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
 * P-4a (A-58, fix r1 B1, B2; fix r2 M1): true when `path` lies inside the second copy at `copyRoot`: lexically, after
 * resolving the nearest existing ancestor of `path` and the copy root through `realpath` (a link or a junction into
 * the copy counts), or when an existing ancestor of `path` is the copy root by (dev, ino). Nothing is created or written. A staging path of an in-place read must be outside the copy.
 */
export function insideCopy(copyRoot: string, path: string): boolean {
  const root = resolve(copyRoot);
  const target = resolve(path);
  if (contains(root, target)) return true;
  if (contains(realpathSync.native(root), realNearest(target))) return true;
  return sameFolderAbove(root, target);
}

/**
 * Fix r2 (M1): true when the copy root is the same file-system object (bigint `dev` and `ino`) as `target` or one of
 * its existing ancestors: another name for the copy folder that neither the names nor `realpath` reveal (a differently
 * cased path on a case-insensitive volume, a bind mount, a device path). An inode number of 0 (a file system without
 * stable file ids) is never a match.
 */
function sameFolderAbove(root: string, target: string): boolean {
  const copy = statSync(root, { bigint: true });
  if (copy.ino === 0n) return false;
  for (let probe = target; ; probe = dirname(probe)) {
    const stat = statSync(probe, { bigint: true, throwIfNoEntry: false });
    if (stat !== undefined && stat.dev === copy.dev && stat.ino === copy.ino) return true;
    if (dirname(probe) === probe) return false;
  }
}
