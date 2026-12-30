# BackThought Limits

Read this document before relying on BackThought for erasure, tamper detection, or
long-term storage. Each section below reproduces the normative specification
from [ARCHITECTURE.md](ARCHITECTURE.md) verbatim between markers so it cannot
drift from the system design, followed by plain-language guidance.

## 1. Erasure and its limits

Plain-language summary: BackThought stores records in append-only encrypted
segments, so "erasing" a profile or collection destroys its encryption keys
rather than rewriting old sealed files. Always update every second-copy drive
after an erasure so old keys do not survive on offline copies.

<!-- ARCH-5.7 -->
Limits, to be printed in the docs and shown in the erase dialog:

1. Erasure is only as complete as the destruction of every copy of the key. An old keyring
   on a forgotten backup, or burned to write-once media, keeps the data readable to anyone
   who also has the passphrase or recovery key. Copies BackThought did not make are invisible
   to it: file-history and shadow-copy features of the operating system, and the version
   history of a cloud-sync folder. The wizard warns when the vault folder is inside one.
2. Flash storage may retain old blocks of an overwritten keyring. Someone with the
   passphrase and forensic tools is not ruled out. Erasure removes the data from the
   product's reach; it is not a forensic guarantee.
3. Ciphertext of erased data stays in sealed segments forever. Its size and the fact that
   it existed remain visible.
4. Data already copied out of BackThought (exports, screenshots, model prompts sent elsewhere
   by the user) is outside its control.
5. Erasing one item by re-key costs a rewrite of that collection.
6. The person who asked cannot check it. The vault's owner holds the keys, so erasure is
   the owner's act and the owner's word. BackThought provides a technical property. It does
   not provide proof to a third party or compliance with any particular law.
<!-- /ARCH-5.7 -->

## 2. What the second-copy chain proves (and does not prove)

Plain-language summary: Sealed segments are tamper-evident, never tamper-proof.
Keep your printed anchor or your working copy so BackThought can detect if an
offline drive is rolled back or replaced with an older copy.

<!-- ARCH-8.2 -->
A drive that simply lacks the newest segments is internally consistent. Rollback,
truncation at the end and whole-drive replacement are detectable **only** by comparing
against a chain head held somewhere else: the working device, the other copy, or the
printed code. The product stores the head in all three places and checks at every
session. The docs say "tamper-evident", never "tamper-proof" or "undeniable".

Two limits no design removes: an anchor that is itself out of date cannot reveal the loss
of segments written after it, and an exact copy of a drive is indistinguishable from the
original. A damaged copy is repaired from the other copy, which is why there are two.
<!-- /ARCH-8.2 -->

## 3. Threat model

Plain-language summary: BackThought protects your vault at rest and detects offline
tampering, but it cannot defend against malware running under your own user
account while the vault is unlocked.

<!-- ARCH-10 -->
| Threat | Covered? | How |
|---|---|---|
| Lost or stolen second-copy drive | Yes | Encrypted content and labels. Clear metadata includes sizes, dates, event ranges and key IDs (sections 4.5 and 5.4) |
| Stolen working device, powered off | Yes, if no `os-protected` key cache | Vault and index encrypted at rest |
| Malware running as the user while unlocked | No | It can read what the user can read. Stated plainly. |
| Ransomware or a bug rewriting the working copy | Detected and recoverable | Hash chain plus an offline sealed copy it could not reach |
| Silent edit of history on a sealed copy | Detected | Chain and manifests |
| Swap of a sealed drive for an older state | Detected if an independent chain head exists | Section 8.2 |
| Administrator on the same machine bypassing read-only flags | Not prevented by software | Hardware write-protect or write-once media |
| Drive failure, fire, loss | Not prevented | Two copies in two places, scheduled verify, restore drill |
| Forgotten passphrase | Recoverable with the recovery key only | Section 5.3 |
| A person asks for their data to be removed | Yes, with the limits in 5.7 | Key destruction |
| Supply-chain compromise of a dependency | Reduced | Minimal dependencies, pinned versions, hash-verified releases |

Network exposure in v1 is zero listening ports except the loopback wizard, which binds
`127.0.0.1` on a random port, exchanges a one-time token for an `HttpOnly` `SameSite=Strict`
cookie named for its port, enforces `Host` and `Origin` on POST with no CORS, serves the page with
`Referrer-Policy: same-origin` (everything else `no-referrer`), and serves a fixed endpoint list (A-59, A-60).
<!-- /ARCH-10 -->

## 4. Platform and signing status (Windows Smart App Control)

> **Windows 11 Smart App Control: untested and not supported in unsigned v0.1.0 (`D-25`).** GitHub runners do not enforce Smart App Control, and passing CI is not evidence that BackThought runs with it enabled. Never disable Windows Smart App Control to run BackThought; Smart App Control verification (`O-2`) moves to the first SignPath-signed build after public release.

- **Windows SmartScreen / Smart App Control:** Release candidates are currently
  unsigned. A SHA-256 checksum proves the archive is intact; it does not make
  Windows trust the publisher. Never disable Windows Smart App Control to run
  BackThought.
- **WinGet:** Deferred from v1. `winget validate` rejects `.cmd` launchers in
  `NestedInstallerFiles`, and BackThought does not ship an unsigned wrapper `.exe`.
- **Supported v1 platforms:** Windows 10/11 (x64 only; Windows on ARM64 is
  refused) and Linux (x86_64 with glibc 2.35 or later; musl and root installs
  are refused). macOS is deferred.
