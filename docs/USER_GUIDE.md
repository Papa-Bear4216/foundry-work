# Foundry User Guide

Foundry is an offline personal databank that encrypts your archives locally,
lets you search them without uploading anything, and seals a tamper-evident
second copy onto an external drive you control.

Before you start, read [LIMITS.md](LIMITS.md) to understand what Foundry does
and does not protect against.

## 1. Install and verify

Foundry installers **never download files from the internet**. Download the
platform archive, the matching installer script, and `SHA256SUMS` from the
release page into the same folder, then verify origin and integrity:

- **Integrity:** Check the archive and installer against `SHA256SUMS`. Each
  released installer also embeds the expected SHA-256 of its matching archive
  and refuses to extract if even one byte differs.
- **Origin (build provenance):** On published releases, verify the archive with:
  ```sh
  gh attestation verify foundry-<version>-<platform>.<ext> -R <owner>/<repo>
  ```
  A checksum proves the file was not modified after download; build provenance
  attestation proves which repository and workflow built it.

### Windows (x64, per-user, no administrator rights)

Place `foundry-<version>-win32-x64.zip` and `install.ps1` in the same folder
and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Foundry installs into `%LOCALAPPDATA%\Programs\Foundry\versions\<version>\`,
places the `foundry` launcher in `%LOCALAPPDATA%\Programs\Foundry\bin\`, and
adds that folder to your user `PATH` (without modifying the system `PATH` or
expanding existing `%VAR%` entries). Open a new terminal and run `foundry check`.

> **Windows 11 Smart App Control: untested and not supported in unsigned v0.1.0 (`D-25`).** GitHub runners do not enforce Smart App Control, and passing CI is not evidence that Foundry runs with it enabled. Never disable Windows Smart App Control to run Foundry; Smart App Control verification (`O-2`) moves to the first SignPath-signed build after public release.

WinGet is deferred from v1 because WinGet rejects `.cmd` nested portable
launchers and Foundry does not ship an unsigned `.exe` wrapper.

### Linux (x86_64, glibc 2.35+, per-user, never run as root)

Place `foundry-<version>-linux-x64.tar.gz` and `install.sh` in the same folder
and run:

```sh
sh ./install.sh
```

Foundry installs into `${XDG_DATA_HOME:-$HOME/.local/share}/foundry-app/versions/<version>/`
and links `$HOME/.local/bin/foundry`. The installer never edits your shell
startup files; if `$HOME/.local/bin` is not on your `PATH`, add:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

## 2. First setup and first import

Run the guided local setup wizard:

```sh
foundry wizard
```

The wizard runs on `127.0.0.1` on a random port, opens in your browser with a
one-time link, and exits when you close the tab. It walks through six steps:

1. **Machine check (`foundry check`):** Checks memory, disk, and encrypted index support.
2. **Vault folder (`foundry init`):** Choose a local folder outside cloud-sync
   folders and outside the Foundry install directory.
3. **Passphrase and recovery key:** Choose a strong passphrase and record the
   printable 14-group recovery key. You must confirm four groups before
   continuing.
4. **Second copy (optional now, recommended):** Configure an external drive
   (exFAT, NTFS, or ext4; FAT32 is refused) and reminder schedule.
5. **People and consent:** Keep the default `me` profile or add `partner`,
   `child`, or `other` with a plain-language consent basis.
6. **First import (`foundry import`):** Paste the full local path to a Google
   Takeout `.zip` file or folder of numbered `.zip` parts.

Command-line equivalent for creating a vault and importing directly:

```sh
foundry init
foundry import /path/to/takeout.zip
```

## 3. Search

Search everything in your encrypted working index locally:

```sh
foundry search "quarterly invoice"
foundry search "dentist" --profile me --from 2025-01-01 --to 2026-01-01
```

Every result shows its event number, source, and import date.

## 4. Second copy (offline backup)

Read [LIMITS.md — What the second-copy chain proves](LIMITS.md#2-what-the-second-copy-chain-proves-and-does-not-prove)
before relying on a second copy.

1. Connect an external drive formatted as exFAT, NTFS, or ext4 (FAT32 is
   refused because of its 4 GiB file limit).
2. Register the drive once:
   ```sh
   foundry vault copy init /path/to/drive/foundry-copy --label backup-1
   ```
3. Seal new segments to the drive during short sessions:
   ```sh
   foundry vault seal /path/to/drive/foundry-copy
   ```
4. Print or save the compact anchor shown after sealing, flip any hardware
   write-protect switch on, and disconnect the drive.
5. Schedule periodic reminders (`daily`, `weekly`, `monthly`, or `manual`):
   ```sh
   foundry vault schedule set --cadence weekly
   ```
6. Optional write-once optical export (no keyring by default so erasure is not
   defeated):
   ```sh
   foundry vault export-iso /path/to/archive.iso
   ```

## 5. Restore drill and full restore

Test your second copy without writing to it:

```sh
foundry vault drill /path/to/drive/foundry-copy
```

To restore onto a clean machine (or empty folder) using only the second-copy
drive, your printed anchor, your passphrase or recovery key, and Foundry:

```sh
foundry vault restore /path/to/drive/foundry-copy --vault /path/to/new-foundry --anchor "<compact anchor>"
```

If you restored using your recovery key, set a new passphrase afterwards:

```sh
foundry vault reset-passphrase --vault /path/to/new-foundry
```

## 6. Erasure and redaction

Read [LIMITS.md — Erasure and its limits](LIMITS.md#1-erasure-and-its-limits)
carefully before erasing data. Foundry reports three separate states (`hidden`,
`removed from the index`, and `key destroyed on N of M copies`) and never
collapses them into a single word.

- **Erase a whole profile (`partner`, `child`, or `other`):**
  ```sh
  foundry profile erase partner --confirm partner
  ```
- **Erase one collection:**
  ```sh
  foundry collection erase me/google-takeout-mail-2024 --confirm me/google-takeout-mail-2024
  ```
- **Redact one item** (hides immediately and adds a tombstone so re-importing
  the same bytes is refused; follow with `foundry vault rekey <collection>` to
  destroy the old collection key):
  ```sh
  foundry redact 42 --confirm 42
  foundry vault rekey me/google-takeout-mail-2024
  ```
- **Check erasure status and see which second copies still need a seal:**
  ```sh
  foundry erase status partner
  ```

After any erasure or collection rekey, run `foundry vault seal` on every
second-copy drive so old keys are replaced there too.

## 7. Upgrade and uninstall

- **Upgrade:** Download the new archive and its matching `install.ps1` /
  `install.sh` and run the installer again. The installer verifies the new
  archive and stages a `foundry check` before switching the active launcher; if
  anything fails, your previous version keeps working.
- **Downgrade:** Refused by default. Pass `-AllowDowngrade` (Windows) or
  `--allow-downgrade` (Linux) only if you intentionally need an older version;
  an older binary will still refuse a vault or index written with a newer
  format.
- **Uninstall:**
  - Windows: `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall`
  - Linux: `sh ./install.sh --uninstall`

  Uninstall removes only files listed in `MANIFEST.sha256` and the Foundry
  launcher/PATH entry. Your vault folder and configuration folder are left
  untouched and their locations are printed on exit.

## 8. Troubleshooting

- **`foundry` is not recognized after installing:** Open a new terminal so the
  updated `PATH` takes effect (on Linux, confirm `$HOME/.local/bin` is on your
  `PATH`).
- **SHA-256 mismatch during install:** Re-download the archive and matching
  installer from the same release. Never bypass verification.
- **Encrypted index failed to load (`[ADDON]`):** Run `foundry check` to see if
  your OS/architecture matches the bundle (Windows x64 or Linux x86_64 with
  glibc 2.35+).
- **Vault busy (`[BUSY]`):** Only one heavy Foundry command runs on a vault at
  a time. Wait for the active command or wizard step to finish.
- **Rollback or tamper warning on a second copy:** Stop immediately. Do not
  overwrite the drive; compare its anchor against your printed anchor and your
  working vault.
