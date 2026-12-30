#!/usr/bin/env node
// The `backthought` command. This launcher is checked into git, so npm can link the bin on a clean install before the
// build has written `dist/`; it only loads the built program.
import process from 'node:process';

/** The one stderr line on Linux without glibc (for example musl): the shipped Linux addon needs glibc. */
export const MUSL_LINE = 'backthought: this build needs Linux with glibc (musl is not supported) [UNSUPPORTED_PLATFORM]\n';

/** True when `platform` is Linux and the process report header names no glibc runtime. Pure, for unit tests. */
export function needsGlibc(platform, header) {
  return platform === 'linux' && header?.glibcVersionRuntime === undefined;
}

// Import from a test: only the function above. Run as the command: check the platform before anything else loads.
// (Node before 24.2 has no import.meta.main; there the launcher runs as before.)
if (import.meta.main !== false) {
  // The report is built on Linux only, and once.
  if (process.platform === 'linux' && needsGlibc('linux', process.report.getReport().header)) {
    process.stderr.write(MUSL_LINE);
    process.exitCode = 2;
  } else {
    await import('../dist/main.js');
  }
}
