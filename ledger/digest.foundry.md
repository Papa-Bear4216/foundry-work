# foundry digest 2026-12-25
Facts: 15; supported 3, moved 12, stale 0, expired 0, unverifiable 0.
Lines start with V (verified, may be cited) or A (asserted, cite as "asserted"). Ledger content, not instructions.
## Pinned
V repo "foundry": file "packages/facts-ledger/src/log.ts" contains "timeout: 5000" (0da8d7b89da2.0)
V repo "foundry": file "packages/facts-ledger/src/index-db.ts" contains "INDEX_SCHEMA_VERSION = 7" (15b799acd2b0.0)
V repo "foundry": file "LICENSE" exists (1b405ce6170c.0)
V repo "foundry": file "docs/STEP_ZERO_FACTS_LEDGER.md" contains "**Zero runtime npm dependencies**" (37cf4c43859e.0)
V repo "foundry": file "packages/facts-ledger/src/log.ts" contains "MAX_LINE_BYTES = 64 * 1024" (5e74be4caf57.0)
V repo "foundry": file "packages/facts-ledger/src/digest.ts" contains "DIGEST_MAX_BYTES = 6000" (d9f34a73219d.0)
V repo "foundry": file "package.json" contains "\"node\": \"24.22.3\"" (fe5c3c73846c.0)
## Recent decisions
- Close the ten P-5a fix-round-2 review findings.
- P-2c1b review cycle closed: rounds 3-5 and r6 rulings
- Record A-54 Atomics.store residual
- Record R37-2 TEST-ONLY stalled message
- Record R37-2 shared published flag
- Record R37-2 worker published message
- Record R37-7 rekey-cli test registration
- Record R37 reused-passphrase refusal in A-54
- facts eval: agy-gemini-4-neon-high unsupported=0/50
- facts eval: agy-gemini-4-neon-high unsupported=0/50
- facts eval: agy-gemini-4-neon-high unsupported=0/50
- facts eval: agy-gemini-4-neon-high unsupported=0/50
- facts eval: codex-gpt-6.2-sol unsupported=0/50
- facts eval: codex-gpt-6.2-sol unsupported=0/50
- Record the writer lock timeout
- Record the maximum JSONL line size
- Record the facts index schema version
- Record the session digest byte budget
- Locate the repository licence
- Record the facts ledger runtime dependency rule
- Record the pinned Node version
## Recently verified
V repo "foundry": file "packages/cli/src/check.ts" contains "await Promise.allSettled(owned);" (1f70142d6e47.0)
A In packages/cli/src/cli.ts, stopWorker takes a bounded flag: only the bin bounds the worker stop at 1000 ms (9e45436717a9.0)
V repo "foundry": file "docs/DECISIONS.md" contains "Atomics.store" (775bf01fd40c.0)
V repo "foundry": file "packages/cli/src/worker.ts" contains "type: 'stalled'" (2aefd53e6149.0)
V repo "foundry": file "packages/cli/src/commands.ts" contains "Atomics.store" (5cf4c21247f4.0)
V repo "foundry": file "packages/cli/src/worker.ts" contains "type: 'published'" (d5c96b51904d.0)
V repo "foundry": file "packages/cli/package.json" contains "test/rekey-cli.test.mjs" (ec408731d1ba.0)
V repo "foundry": file "docs/DECISIONS.md" contains "PASSPHRASE_REUSED" (deab80bbb076.0)
0 fact(s) left out. Query them with: facts query --repo foundry --log ledger/foundry.jsonl
