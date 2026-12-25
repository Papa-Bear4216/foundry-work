import { readdirSync, realpathSync, statSync } from 'node:fs';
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
 * the copy counts), or when an existing ancestor of `path` is a copy folder by (dev, ino). Nothing is written.
 */
export function insideCopy(copyRoot: string, path: string): boolean {
  const root = resolve(copyRoot);
  const target = resolve(path);
  if (contains(root, target)) return true;
  if (contains(realpathSync.native(root), realNearest(target))) return true;
  return sameFolderAbove(root, target);
}

type FolderId = { dev: bigint; ino: bigint };

function folderId(path: string): FolderId | undefined {
  try {
    const stat = statSync(path, { bigint: true, throwIfNoEntry: false });
    return stat?.isDirectory() ? stat : undefined;
  } catch (error) {
    if ((error as { code?: string }).code === 'ENOTDIR') return undefined;
    throw error;
  }
}

/** Internal identity check; inject the filesystem observations in unit tests. Inode 0 never matches. */
export function sameFolderAbove(
  root: string, target: string, identify = folderId,
  children = (path: string) => readdirSync(path, { withFileTypes: true }).map(entry => entry.name),
): boolean {
  const ancestors = new Map<bigint, Set<bigint>>();
  for (let probe = target; ; probe = dirname(probe)) {
    const stat = identify(probe);
    if (stat !== undefined && stat.ino !== 0n) {
      let inodes = ancestors.get(stat.dev);
      if (inodes === undefined) ancestors.set(stat.dev, inodes = new Set());
      inodes.add(stat.ino);
    }
    if (dirname(probe) === probe) break;
  }
  const matches = (stat: FolderId | undefined) => stat !== undefined && ancestors.get(stat.dev)?.has(stat.ino) === true;
  if (matches(identify(root)) || matches(identify(join(root, 'keyring')))) return true;
  const segments = join(root, 'segments');
  const segmentRoot = identify(segments);
  if (matches(segmentRoot)) return true;
  return segmentRoot !== undefined && children(segments).some(name => matches(identify(join(segments, name))));
}
