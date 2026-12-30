# BackThought

> Formerly working name "Foundry" (`D-26`). Status: **v1 candidate, not released.** Pre-release builds from this working repository are never shipped; public release awaits P-8 publication under `Dysfunction-Junction/backthought`.

BackThought is an offline personal databank that runs on a computer you own. You point it at
your data exports (starting with Google Takeout), it encrypts everything into an append-only,
hash-chained vault on your disk, seals a tamper-evident second copy onto an external drive
you choose, and lets you search your own history locally. Nothing is uploaded anywhere, and
nothing stays running in the background.

> **Important — read before using:** See **[docs/LIMITS.md](docs/LIMITS.md)** for the exact
> limits of cryptographic erasure, second-copy tamper evidence, and the threat model.

## What v1 does

1. **Setup wizard (`backthought wizard`):** Loopback-only (`127.0.0.1`, random port, one-time
   token, exits when closed) six-step setup covering hardware check, vault location,
   passphrase + printable 14-group recovery key, second-copy drive, profiles/consent, and
   first Takeout import. Every step has a command-line equivalent.
2. **Guided Takeout import (`backthought import`):** Streams multi-part Google Takeout `.zip`
   archives (Mail, Contacts, Calendar) without unpacking to disk, with idempotent re-import
   and redaction-tombstone enforcement.
3. **Encrypted append-only vault (`FVR1` + `foundry-keyring/2`):** Per-profile and
   per-collection random keys, signed segment manifests, and an independent Python reference
   reader (`packages/vault/reference/reader.py`).
4. **Encrypted local search (`backthought search`):** SQLCipher-encrypted working index
   (fail-closed, FTS5 BM25) over everything imported, with zero network traffic.
5. **Offline second copy & restore drill (`backthought vault copy/seal/drill/restore`):**
   Mode B external-drive sessions (FAT32 refused), rollback/tamper detection, printable text
   and QR anchors, OS reminder scheduling, write-once ISO export, and read-only restore
   drills.
6. **Key-destruction erasure & item redaction (`backthought profile/collection erase`, `backthought redact`, `backthought vault rekey`):**
   Reports `hidden`, `removed from the index`, and `key destroyed on N of M copies` separately.

## Tested platforms (v1)

- **Windows 10/11 (x64 only):** Per-user zip bundle + local `install.ps1` (PowerShell 5.1+,
  no administrator rights). Windows on ARM64 is refused. WinGet is deferred from v1 because
  `winget validate` rejects `.cmd` nested portable launchers and BackThought does not ship an
  unsigned wrapper `.exe`.
- **Linux (x86_64, glibc 2.35+):** Per-user `.tar.gz` bundle + local `install.sh` (non-root).
  musl and older glibc are refused.
- **macOS:** Deferred.

> **Windows 11 Smart App Control: untested and not supported in unsigned v0.1.0 (`D-25`).** GitHub runners do not enforce Smart App Control, and passing CI is not evidence that BackThought runs with it enabled. Never disable Windows Smart App Control to run BackThought; Smart App Control verification (`O-2`) moves to the first SignPath-signed build after public release.

| Tier | Machine | What runs |
|---|---|---|
| 0 | 4 GiB RAM | Vault, import, full-text search, second copy, restore drill, setup wizard. Zero resident daemons. |
| 1 | 8 GiB RAM, 4 cores | Tier 0 (plus opt-in local embeddings/models in Phase 3+). |
| 2 | 16 GiB RAM or a GPU | Tier 1 (plus opt-in larger local models/verifier in Phase 3+). |

## Install and verify

BackThought installers **never download files from the internet**. Download the archive, matching
installer script, and `SHA256SUMS` for a published release into the same folder, verify the
checksum and build provenance (`gh attestation verify`), and run the local installer:

- **Windows:** `powershell -ExecutionPolicy Bypass -File .\install.ps1`
- **Linux:** `sh ./install.sh`

See **[docs/USER_GUIDE.md](docs/USER_GUIDE.md)** for full install, verification, upgrade,
uninstall, and troubleshooting steps.

## Quick start

```sh
backthought check
backthought wizard
```

Or command-line only:

```sh
backthought init
backthought import /path/to/takeout.zip
backthought search "quarterly invoice"
```

## Documentation

| Document | Read it when |
|---|---|
| [docs/LIMITS.md](docs/LIMITS.md) | You want the exact limits of erasure, tamper evidence, threat model, and signing status. |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | You want step-by-step instructions for install, import, search, second copy, restore, and erasure. |
| [docs/V1_MEASURES.md](docs/V1_MEASURES.md) | You want measured v1 performance, memory, offline, restore, and identifier-scan evidence. |
| [docs/PRODUCT_SPEC.md](docs/PRODUCT_SPEC.md) | You want the full product specification and v1 success measures. |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | You are building or auditing the vault, index, importers, or wizard. |
| [docs/ROADMAP.md](docs/ROADMAP.md) | You want work-package status across Phases 1–6. |
| [docs/DECISIONS.md](docs/DECISIONS.md) | You want to know what is settled, assumed, or still open for P-8. |

## Verification from source

Requires Node.js `24.22.3` (`package.json` `engines.node`):

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run check:identifiers
npm run check:archive-scanner
npm run check:limits-sync
npm run check:no-bare-node
npm run check:licenses
npm run check:runtime-dependencies
npm run typecheck
npm run build
```

## License

MIT. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
