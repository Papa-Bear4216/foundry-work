// CI sync check (A-67 §2): verify docs/LIMITS.md reproduces Architecture §§5.7, 8.2, and 10 verbatim
// between markers by exact section-boundary comparison, docs/USER_GUIDE.md links to LIMITS.md beside
// erase and second-copy sections, README.md is updated out of spec-only wording, and docs/V1_MEASURES.md
// is excluded from release bundles.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function normalizeLf(text) {
  return text.replaceAll('\r\n', '\n');
}

function extractMarkedBlock(markdown, tag) {
  const startMarker = `<!-- ${tag} -->`;
  const endMarker = `<!-- /${tag} -->`;
  const start = markdown.indexOf(startMarker);
  const end = markdown.indexOf(endMarker);
  assert(start >= 0, `docs/LIMITS.md is missing start marker ${startMarker}`);
  assert(end > start, `docs/LIMITS.md is missing end marker ${endMarker}`);
  assert.equal(markdown.indexOf(startMarker, start + 1), -1, `Duplicate ${startMarker} marker in docs/LIMITS.md`);
  return markdown.slice(start + startMarker.length, end).trim();
}

function extractSectionBetween(markdown, startAnchor, endAnchor, includeStart = false) {
  const s = markdown.indexOf(startAnchor);
  assert(s >= 0, `docs/ARCHITECTURE.md is missing anchor: ${startAnchor}`);
  const bodyStart = includeStart ? s : s + startAnchor.length;
  const e = markdown.indexOf(endAnchor, bodyStart);
  assert(e > bodyStart, `docs/ARCHITECTURE.md is missing end anchor: ${endAnchor}`);
  return markdown.slice(bodyStart, e).trim();
}

const arch = normalizeLf(readFileSync(join(REPO_ROOT, 'docs', 'ARCHITECTURE.md'), 'utf8'));
const limits = normalizeLf(readFileSync(join(REPO_ROOT, 'docs', 'LIMITS.md'), 'utf8'));
const guide = normalizeLf(readFileSync(join(REPO_ROOT, 'docs', 'USER_GUIDE.md'), 'utf8'));
const readme = normalizeLf(readFileSync(join(REPO_ROOT, 'README.md'), 'utf8'));
const allowlist = normalizeLf(readFileSync(join(REPO_ROOT, 'packaging', 'npm', 'allowlist.txt'), 'utf8'));
const bundleBuilder = normalizeLf(readFileSync(join(REPO_ROOT, 'packaging', 'bundle', 'build-bundle.mjs'), 'utf8'));

// 1. Compare each marked block in docs/LIMITS.md for EXACT equality with its complete authoritative section in ARCHITECTURE.md.
const expectedBlocks = {
  'ARCH-5.7': extractSectionBetween(arch, 'Limits, to be printed in the docs and shown in the erase dialog:', '\n## 6. Index', true),
  'ARCH-8.2': extractSectionBetween(arch, '### 8.2 What the chain proves\n', '\n### 8.3 Restore drill', false),
  'ARCH-10': extractSectionBetween(arch, '## 10. Threat model\n', '\n## 11. Relationship map', false),
};
for (const [tag, authoritative] of Object.entries(expectedBlocks)) {
  const actual = extractMarkedBlock(limits, tag);
  assert.equal(
    actual,
    authoritative,
    `Block ${tag} in docs/LIMITS.md does not match docs/ARCHITECTURE.md verbatim (full section comparison)`,
  );
}

// 2. Smart App Control verbatim D-25 notice must appear in docs/LIMITS.md, docs/USER_GUIDE.md, and README.md.
const SAC_NOTICE = '**Windows 11 Smart App Control: untested and not supported in unsigned v0.1.0 (`D-25`).** GitHub runners do not enforce Smart App Control, and passing CI is not evidence that BackThought runs with it enabled. Never disable Windows Smart App Control to run BackThought; Smart App Control verification (`O-2`) moves to the first SignPath-signed build after public release.';
for (const [name, content] of [
  ['docs/LIMITS.md', limits],
  ['docs/USER_GUIDE.md', guide],
  ['README.md', readme],
]) {
  assert(content.includes(SAC_NOTICE), `${name} must include the verbatim Smart App Control D-25 notice`);
}

// 3. docs/USER_GUIDE.md must include Markdown links to LIMITS.md beside both second-copy and erasure sections.
const secondCopyIdx = guide.indexOf('## 4. Second copy');
const restoreIdx = guide.indexOf('## 5. Restore drill');
const eraseIdx = guide.indexOf('## 6. Erasure');
const upgradeIdx = guide.indexOf('## 7. Upgrade');
assert(secondCopyIdx >= 0 && restoreIdx > secondCopyIdx && eraseIdx > restoreIdx && upgradeIdx > eraseIdx,
  'docs/USER_GUIDE.md missing expected section headings');
assert(/\]\(LIMITS\.md(?:#[^)]+)?\)/u.test(guide.slice(secondCopyIdx, restoreIdx)),
  'docs/USER_GUIDE.md must link to LIMITS.md in the second-copy section');
assert(/\]\(LIMITS\.md(?:#[^)]+)?\)/u.test(guide.slice(eraseIdx, upgradeIdx)),
  'docs/USER_GUIDE.md must link to LIMITS.md in the erasure section');

// 4. README.md must no longer carry spec-only wording and must link via valid Markdown links to LIMITS, USER_GUIDE, V1_MEASURES.
assert(!/specification only,\s*no code yet/iu.test(readme), 'README.md must not say "specification only, no code yet"');
assert(readme.includes('v1 candidate, not released'), 'README.md must state status as "v1 candidate, not released"');
for (const target of ['docs/LIMITS.md', 'docs/USER_GUIDE.md', 'docs/V1_MEASURES.md']) {
  assert(existsSync(join(REPO_ROOT, ...target.split('/'))), `Linked document does not exist: ${target}`);
  assert(readme.includes(`](${target})`), `README.md must contain a Markdown link to ${target}`);
}

// 5. docs/V1_MEASURES.md must NEVER be shipped inside a release bundle (circular artifact hash).
assert(!allowlist.includes('V1_MEASURES.md'), 'V1_MEASURES.md must not be in packaging/npm/allowlist.txt');
assert(!bundleBuilder.includes('V1_MEASURES.md'), 'V1_MEASURES.md must not be copied by packaging/bundle/build-bundle.mjs');

console.log('Limits sync and release-doc hygiene check passed (ARCH-5.7, ARCH-8.2, ARCH-10 exact section match; SAC notice and links verified).');
