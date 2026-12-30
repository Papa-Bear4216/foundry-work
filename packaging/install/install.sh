#!/bin/sh
# BackThought local-archive installer for Linux (x86_64, glibc 2.35+, per-user, non-root).
# Never downloads from the network. Installs a verified local tar.gz archive beside this script (or --archive <path>).
# Usage:
#   sh ./install.sh [--archive <path>] [--uninstall] [--allow-downgrade]
set -eu

# Stamped by packaging/bundle/build-bundle.mjs during bundle creation.
EXPECTED_VERSION='__BACKTHOUGHT_VERSION__'
EXPECTED_ARCHIVE_NAME='__BACKTHOUGHT_ARCHIVE_NAME__'
EXPECTED_SHA256='__BACKTHOUGHT_ARCHIVE_SHA256__'

ARCHIVE_ARG=''
UNINSTALL=0
ALLOW_DOWNGRADE=0

fail() {
  printf 'backthought install: %s\n' "$1" >&2
  exit 1
}

usage() {
  printf 'Usage: sh install.sh [--archive <path>] [--uninstall] [--allow-downgrade]\n'
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --archive)
      [ "$#" -ge 2 ] || fail '--archive requires a path'
      ARCHIVE_ARG="$2"
      shift 2
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    --allow-downgrade)
      ALLOW_DOWNGRADE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail "Unknown option: $1"
      ;;
  esac
done

[ -n "${HOME:-}" ] || fail 'HOME environment variable is not set.'

# Refuse root for BOTH install and uninstall before touching any path or manifest.
if [ "$(id -u)" -eq 0 ]; then
  fail 'Do not run the BackThought installer as root. Install or uninstall per-user under your own account.'
fi

case "${XDG_DATA_HOME:-}" in
  /*) DATA_HOME="$XDG_DATA_HOME" ;;
  *)  DATA_HOME="$HOME/.local/share" ;;
esac
case "${XDG_CONFIG_HOME:-}" in
  /*) CONFIG_DIR="$XDG_CONFIG_HOME/backthought" ;;
  *)  CONFIG_DIR="$HOME/.config/backthought" ;;
esac

INSTALL_ROOT="$DATA_HOME/backthought-app"
VERSIONS_DIR="$INSTALL_ROOT/versions"
BIN_DIR="$HOME/.local/bin"
SYMLINK_PATH="$BIN_DIR/backthought"
CURRENT_META="$INSTALL_ROOT/current.version"

is_safe_rel_path() {
  case "$1" in
    ''|/*|*\\*|..|../*|*/..|*/../*|.|./*|*/.|*/./*) return 1 ;;
    *) return 0 ;;
  esac
}

semver_lt() {
  # Returns 0 (true) if $1 < $2 (numeric major.minor.patch, optional -prerelease).
  a_core="${1%%-*}"
  b_core="${2%%-*}"
  a_pre="${1#"$a_core"}"
  b_pre="${2#"$b_core"}"
  OLD_IFS="$IFS"
  IFS='.'
  set -- $a_core
  a1="${1:-0}"; a2="${2:-0}"; a3="${3:-0}"
  set -- $b_core
  b1="${1:-0}"; b2="${2:-0}"; b3="${3:-0}"
  IFS="$OLD_IFS"
  [ "$a1" -lt "$b1" ] && return 0
  [ "$a1" -gt "$b1" ] && return 1
  [ "$a2" -lt "$b2" ] && return 0
  [ "$a2" -gt "$b2" ] && return 1
  [ "$a3" -lt "$b3" ] && return 0
  [ "$a3" -gt "$b3" ] && return 1
  if [ -n "$a_pre" ] && [ -z "$b_pre" ]; then return 0; fi
  if [ -z "$a_pre" ] && [ -n "$b_pre" ]; then return 1; fi
  [ "$a_pre" != "$b_pre" ] && [ "$(printf '%s\n%s\n' "$a_pre" "$b_pre" | LC_ALL=C sort | head -n 1)" = "$a_pre" ] && return 0
  return 1
}

remove_empty_dirs_up() {
  stop_dir="$1"
  cur="$2"
  while [ "$cur" != "$stop_dir" ] && [ "$cur" != "/" ] && [ "$cur" != "." ]; do
    rmdir "$cur" 2>/dev/null || break
    cur=$(dirname "$cur")
  done
  rmdir "$stop_dir" 2>/dev/null || true
}

assert_no_symlink_chain() {
  base="$1"
  rel="$2"
  [ ! -L "$base" ] || fail "Refusing symbolic link at $base"
  cur="$base"
  OLD_IFS="$IFS"
  IFS='/'
  for seg in $rel; do
    cur="$cur/$seg"
    if [ -L "$cur" ]; then
      IFS="$OLD_IFS"
      fail "Refusing symbolic link in path: $rel"
    fi
  done
  IFS="$OLD_IFS"
}

remove_manifest_version_dir() {
  vdir="$1"
  [ ! -L "$vdir" ] || fail "Refusing symbolic link version directory: $vdir"
  manifest="$vdir/MANIFEST.sha256"
  [ -f "$manifest" ] || return 1
  [ ! -L "$manifest" ] || fail "Refusing symbolic link manifest: $manifest"
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    rel="${line#*  }"
    [ "$rel" != "$line" ] || fail "Malformed line in MANIFEST.sha256"
    is_safe_rel_path "$rel" || fail "Refusing unsafe path in MANIFEST.sha256: $rel"
    assert_no_symlink_chain "$vdir" "$rel"
    target="$vdir/$rel"
    if [ -f "$target" ] && [ ! -L "$target" ]; then
      rm -f "$target" || return 1
    fi
    remove_empty_dirs_up "$vdir" "$(dirname "$target")"
  done < "$manifest"
  rm -f "$manifest" 2>/dev/null || true
  rmdir "$vdir" 2>/dev/null || true
}

is_our_symlink() {
  [ -L "$SYMLINK_PATH" ] || return 1
  link_target=$(readlink "$SYMLINK_PATH" 2>/dev/null || true)
  case "$link_target" in
    "$VERSIONS_DIR/"*/backthought) return 0 ;;
    *) return 1 ;;
  esac
}

if [ "$UNINSTALL" -eq 1 ]; then
  [ ! -L "$INSTALL_ROOT" ] || fail "Refusing symbolic link at install root: $INSTALL_ROOT"
  [ ! -L "$VERSIONS_DIR" ] || fail "Refusing symbolic link at versions directory: $VERSIONS_DIR"
  if [ -L "$SYMLINK_PATH" ]; then
    if is_our_symlink; then
      rm -f "$SYMLINK_PATH"
    else
      fail "Refusing to remove $SYMLINK_PATH because it does not point to BackThought."
    fi
  elif [ -e "$SYMLINK_PATH" ]; then
    fail "Refusing to remove $SYMLINK_PATH because it is not a BackThought symlink."
  fi
  [ ! -L "$CURRENT_META" ] && rm -f "$CURRENT_META" 2>/dev/null || true
  if [ -d "$VERSIONS_DIR" ]; then
    for child in "$VERSIONS_DIR"/*; do
      [ -e "$child" ] || [ -L "$child" ] || continue
      [ ! -L "$child" ] || fail "Refusing symbolic link inside versions directory: $child"
      [ -d "$child" ] || continue
      if [ -f "$child/MANIFEST.sha256" ]; then
        remove_manifest_version_dir "$child" || fail "Could not cleanly remove $child"
      fi
    done
  fi
  rmdir "$VERSIONS_DIR" 2>/dev/null || true
  rmdir "$INSTALL_ROOT" 2>/dev/null || true
  printf 'BackThought uninstalled. Only manifest-listed files and the BackThought symlink were removed.\n'
  printf 'Untouched vault location (default): %s\n' "$HOME/BackThought"
  printf 'Untouched config location: %s\n' "$CONFIG_DIR"
  exit 0
fi

# 1. Check stamped constants and platform requirements (Linux x86_64, glibc >= 2.35).
case "$EXPECTED_VERSION" in
  __BACKTHOUGHT_*) fail 'This install.sh template has not been stamped with a release version and SHA-256.' ;;
esac
case "$EXPECTED_SHA256" in
  ''|__BACKTHOUGHT_*) fail 'This install.sh template has not been stamped with an archive SHA-256.' ;;
esac

OS_NAME=$(uname -s 2>/dev/null || true)
ARCH_NAME=$(uname -m 2>/dev/null || true)
[ "$OS_NAME" = 'Linux' ] || fail "Unsupported OS '$OS_NAME'. BackThought v1 supports Linux x86_64 only."
[ "$ARCH_NAME" = 'x86_64' ] || fail "Unsupported architecture '$ARCH_NAME'. BackThought v1 supports Linux x86_64 only."

GLIBC_OUT=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
case "$GLIBC_OUT" in
  glibc\ *)
    GLIBC_VER="${GLIBC_OUT#glibc }"
    GLIBC_MAJ="${GLIBC_VER%%.*}"
    GLIBC_REST="${GLIBC_VER#*.}"
    GLIBC_MIN="${GLIBC_REST%%.*}"
    if [ "$GLIBC_MAJ" -lt 2 ] || { [ "$GLIBC_MAJ" -eq 2 ] && [ "$GLIBC_MIN" -lt 35 ]; }; then
      fail "glibc $GLIBC_VER is too old. BackThought v1 requires glibc 2.35 or later."
    fi
    ;;
  *)
    fail 'Linux glibc 2.35 or later is required (musl and non-glibc systems are not supported).'
    ;;
esac

# Refuse to overwrite a $HOME/.local/bin/backthought that does not belong to BackThought.
if [ -e "$SYMLINK_PATH" ] || [ -L "$SYMLINK_PATH" ]; then
  is_our_symlink || fail "Refusing to overwrite existing non-BackThought command at $SYMLINK_PATH"
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -n "$ARCHIVE_ARG" ]; then
  ARCHIVE_SOURCE="$ARCHIVE_ARG"
else
  ARCHIVE_SOURCE="$SCRIPT_DIR/$EXPECTED_ARCHIVE_NAME"
fi
[ -f "$ARCHIVE_SOURCE" ] || fail "Local archive not found: $ARCHIVE_SOURCE"

# Downgrade refusal check.
if [ -f "$CURRENT_META" ]; then
  INSTALLED_VER=$(cat "$CURRENT_META" 2>/dev/null || true)
  if [ -n "$INSTALLED_VER" ] && semver_lt "$EXPECTED_VERSION" "$INSTALLED_VER" && [ "$ALLOW_DOWNGRADE" -ne 1 ]; then
    fail "Installed BackThought version $INSTALLED_VER is newer than $EXPECTED_VERSION. Pass --allow-downgrade to override."
  fi
fi

# 2. Copy archive to a private temp directory (0700), then hash THAT copy.
TEMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/backthought-inst.XXXXXX")
chmod 700 "$TEMP_DIR"
STAGING_DIR=''
cleanup() {
  if [ -n "$STAGING_DIR" ] && [ -d "$STAGING_DIR" ]; then
    if [ -f "$STAGING_DIR/MANIFEST.sha256" ]; then
      remove_manifest_version_dir "$STAGING_DIR" || true
    else
      rm -rf "$STAGING_DIR" 2>/dev/null || true
    fi
  fi
  rm -rf "$TEMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

LOCAL_COPY="$TEMP_DIR/$EXPECTED_ARCHIVE_NAME"
cp -- "$ARCHIVE_SOURCE" "$LOCAL_COPY"
ACTUAL_SHA256=$(sha256sum "$LOCAL_COPY" | awk '{print tolower($1)}')
EXPECTED_LOWER=$(printf '%s' "$EXPECTED_SHA256" | tr 'A-F' 'a-f')
if [ "$ACTUAL_SHA256" != "$EXPECTED_LOWER" ]; then
  fail "Archive SHA-256 mismatch. Expected $EXPECTED_LOWER, got $ACTUAL_SHA256. Nothing was extracted."
fi

# 3. Verify tar paths before extracting into versions/.staging-<random>.
EXPECTED_PREFIX="backthought-$EXPECTED_VERSION-linux-x64/"
tar -tzf "$LOCAL_COPY" | while IFS= read -r entry; do
  case "$entry" in
    "$EXPECTED_PREFIX"*)
      rel="${entry#"$EXPECTED_PREFIX"}"
      [ -z "$rel" ] && continue
      is_safe_rel_path "${rel%/}" || fail "Unsafe path in archive: $entry"
      ;;
    *)
      fail "Unexpected entry outside $EXPECTED_PREFIX in archive: $entry"
      ;;
  esac
done

mkdir -p "$VERSIONS_DIR"
STAGING_DIR=$(mktemp -d "$VERSIONS_DIR/.staging-XXXXXX")
chmod 700 "$STAGING_DIR"
tar -xzf "$LOCAL_COPY" --strip-components=1 -C "$STAGING_DIR"

[ -f "$STAGING_DIR/MANIFEST.sha256" ] || fail 'Extracted archive is missing MANIFEST.sha256.'
(cd "$STAGING_DIR" && sha256sum -c MANIFEST.sha256 >/dev/null) || fail 'Manifest checksum verification failed.'

# 4. Run staged `backthought check --json` (must load bundled Node and SQLCipher addon).
[ -x "$STAGING_DIR/backthought" ] || fail 'Staged bundle is missing executable backthought launcher.'
"$STAGING_DIR/backthought" check --json >/dev/null || fail "Staged 'backthought check' failed. Existing installation was left untouched."

# 5. Move into versions/<ver> (same-version repair via rename-aside), then atomically replace symlink.
TARGET_DIR="$VERSIONS_DIR/$EXPECTED_VERSION"
BACKUP_DIR=''
if [ -d "$TARGET_DIR" ]; then
  BACKUP_DIR="$VERSIONS_DIR/$EXPECTED_VERSION.old.$$"
  mv "$TARGET_DIR" "$BACKUP_DIR"
fi
if ! mv "$STAGING_DIR" "$TARGET_DIR"; then
  if [ -n "$BACKUP_DIR" ] && [ -d "$BACKUP_DIR" ] && [ ! -d "$TARGET_DIR" ]; then
    mv "$BACKUP_DIR" "$TARGET_DIR" || true
  fi
  fail 'Could not move staged version into place.'
fi
STAGING_DIR=''

mkdir -p "$BIN_DIR"
TMP_LINK="$BIN_DIR/.backthought.tmp.$$"
ln -s "$TARGET_DIR/backthought" "$TMP_LINK"
mv -Tf "$TMP_LINK" "$SYMLINK_PATH"

TMP_META="$INSTALL_ROOT/.current.tmp.$$"
printf '%s\n' "$EXPECTED_VERSION" > "$TMP_META"
mv -f "$TMP_META" "$CURRENT_META"

# 6. Remove older versions (best-effort; leave busy/locked versions for next run).
if [ -n "$BACKUP_DIR" ] && [ -d "$BACKUP_DIR" ]; then
  remove_manifest_version_dir "$BACKUP_DIR" || true
fi
for old in "$VERSIONS_DIR"/*; do
  [ -d "$old" ] || continue
  base=$(basename "$old")
  [ "$base" = "$EXPECTED_VERSION" ] && continue
  if [ -f "$old/MANIFEST.sha256" ]; then
    remove_manifest_version_dir "$old" || true
  fi
done

printf 'Installed BackThought %s to %s\n' "$EXPECTED_VERSION" "$TARGET_DIR"
printf 'Command: %s\n' "$SYMLINK_PATH"
case ":${PATH:-}:" in
  *":$BIN_DIR:"*) ;;
  *)
    printf 'Note: %s is not on your PATH. Add this line to your shell profile if desired:\n' "$BIN_DIR"
    printf '  export PATH="$HOME/.local/bin:$PATH"\n'
    ;;
esac
