/** Request bodies for the wizard server (secrets arrive this way from P-5b on). */
import { Buffer } from 'node:buffer';
import type { IncomingMessage } from 'node:http';

/** The largest request body read (secrets are at most 64 KiB, like the CLI's stdin limit). */
export const MAX_BODY_BYTES = 64 * 1024;

/**
 * Read a request body into ONE unpooled Buffer of at most `limit` bytes; every socket chunk is zeroed after it is
 * copied (secrets arrive this way from P-5b on). The caller zeroes the result. Rejects a longer body.
 */
export function readBody(request: IncomingMessage, limit: number = MAX_BODY_BYTES): Promise<Buffer> {
  return new Promise((resolveBody, rejectBody) => {
    const bytes = Buffer.alloc(limit);
    let length = 0;
    let failed = false;
    request.on('data', chunk => {
      try {
        if (failed) return;
        if (length + chunk.length > limit) {
          failed = true;
          bytes.fill(0);
          rejectBody(new Error('the request body is too long'));
          return;
        }
        bytes.set(chunk, length);
        length += chunk.length;
      } finally {
        chunk.fill(0);
      }
    });
    request.on('end', () => {
      if (failed) return;
      const out = Buffer.alloc(length);
      bytes.copy(out, 0, 0, length);
      bytes.fill(0);
      resolveBody(out);
    });
    request.on('error', error => {
      if (failed) return;
      failed = true;
      bytes.fill(0);
      rejectBody(error);
    });
  });
}
