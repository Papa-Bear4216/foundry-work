export { IndexError, openSqlDriver, SQLCIPHER_PARAMETERS, verifySqlCipherAddon } from './driver.ts';
export type { IndexPolicy, OpenOptions, SqlDriver, SqlStatement, SqlValue } from './driver.ts';
export { applyIncremental, blobTombstone, initializeSchema } from './projection.ts';
export type { DeriveItem, ProjectionOptions, ProjectionResult } from './projection.ts';
export { search } from './search.ts';
export type { SearchHit, SearchOptions } from './search.ts';
export {
  assertKeyringNotOlder, authenticateCopyKeyring, openItemKeyLookup, readIndexGeneration, readProvenIndexGeneration, rebuildIndex, removeStatusScratch, rebuildIndexUnlessCurrent, searchIndex,
  updateIndex,
} from './store.ts';
export type {
  AuthenticatedCopyKeyring, IndexGeneration, IndexItemKeyLookup, IndexStoreOptions, ProvenIndexGeneration, RebuildResult, TombstoneSet,
} from './store.ts';
