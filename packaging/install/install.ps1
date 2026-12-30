# BackThought local-archive installer for Windows (x64, per-user, PowerShell 5.1+).
# Never downloads from the network. Installs a verified local zip archive beside this script (or -Archive <path>).
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1 [-Archive <path>] [-Uninstall] [-AllowDowngrade]
param(
  [string]$Archive = '',
  [switch]$Uninstall,
  [switch]$AllowDowngrade
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Stamped by packaging/bundle/build-bundle.mjs during bundle creation.
$ExpectedVersion = '__BACKTHOUGHT_VERSION__'
$ExpectedArchiveName = '__BACKTHOUGHT_ARCHIVE_NAME__'
$ExpectedSha256 = '__BACKTHOUGHT_ARCHIVE_SHA256__'

function Fail([string]$Message) {
  [Console]::Error.WriteLine("backthought install: $Message")
  exit 1
}

function Get-Sha256Hex([string]$FilePath) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $stream = [System.IO.File]::OpenRead($FilePath)
    try {
      $hashBytes = $sha.ComputeHash($stream)
      return ([System.BitConverter]::ToString($hashBytes).Replace('-', '').ToLowerInvariant())
    } finally {
      $stream.Dispose()
    }
  } finally {
    $sha.Dispose()
  }
}

function Parse-Semver([string]$Version) {
  if ($Version.Length -gt 64) { return $null }
  if ($Version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?$') {
    return $null
  }
  return [pscustomobject]@{
    Major = [int]$Matches[1]
    Minor = [int]$Matches[2]
    Patch = [int]$Matches[3]
    Pre   = if ($Matches.ContainsKey(4) -and $null -ne $Matches[4]) { [string]$Matches[4] } else { '' }
  }
}

function Compare-Semver([string]$A, [string]$B) {
  $pa = Parse-Semver $A
  $pb = Parse-Semver $B
  if ($null -eq $pa -or $null -eq $pb) { Fail "Malformed version number in comparison ('$A' vs '$B')." }
  foreach ($field in @('Major', 'Minor', 'Patch')) {
    if ($pa.$field -lt $pb.$field) { return -1 }
    if ($pa.$field -gt $pb.$field) { return 1 }
  }
  if ($pa.Pre -eq '' -and $pb.Pre -ne '') { return 1 }
  if ($pa.Pre -ne '' -and $pb.Pre -eq '') { return -1 }
  if ($pa.Pre -eq '' -and $pb.Pre -eq '') { return 0 }
  $aParts = $pa.Pre -split '\.'
  $bParts = $pb.Pre -split '\.'
  $max = [Math]::Max($aParts.Length, $bParts.Length)
  for ($i = 0; $i -lt $max; $i++) {
    if ($i -ge $aParts.Length) { return -1 }
    if ($i -ge $bParts.Length) { return 1 }
    $ai = $aParts[$i]; $bi = $bParts[$i]
    $aNum = $ai -match '^\d+$'; $bNum = $bi -match '^\d+$'
    if ($aNum -and $bNum) {
      $an = [long]$ai; $bn = [long]$bi
      if ($an -lt $bn) { return -1 }
      if ($an -gt $bn) { return 1 }
    } elseif ($aNum -and -not $bNum) { return -1 }
    elseif (-not $aNum -and $bNum) { return 1 }
    else {
      $c = [string]::CompareOrdinal($ai, $bi)
      if ($c -ne 0) { return $c }
    }
  }
  return 0
}

function Get-NativeArchitecture {
  $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $false)
  if ($null -eq $key) { Fail 'Could not read native processor architecture from registry.' }
  try {
    $arch = [string]$key.GetValue('PROCESSOR_ARCHITECTURE', '')
    return $arch.Trim().ToUpperInvariant()
  } finally {
    $key.Dispose()
  }
}

function Broadcast-EnvironmentChange {
  if (-not ('BackThoughtEnvNotify' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class BackThoughtEnvNotify {
  [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern IntPtr SendMessageTimeout(
    IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
}
"@ -ErrorAction SilentlyContinue
  }
  try {
    $res = [UIntPtr]::Zero
    [void][BackThoughtEnvNotify]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, 'Environment', 0x0002, 2000, [ref]$res)
  } catch {
    # Non-fatal on headless sessions without a desktop window station.
  }
}

function Update-UserPath([string]$BinDir, [bool]$Remove) {
  $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
  if ($null -eq $envKey) { Fail 'Could not open HKCU\Environment registry key.' }
  try {
    # Preserve %VAR% entries verbatim with DoNotExpandEnvironmentNames and REG_EXPAND_SZ (never use setx).
    $raw = [string]$envKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $parts = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrEmpty($raw)) {
      foreach ($segment in ($raw -split ';')) {
        if (-not [string]::IsNullOrWhiteSpace($segment)) { $parts.Add($segment) }
      }
    }
    $targetNorm = $BinDir.TrimEnd('\').ToLowerInvariant()
    $filtered = New-Object System.Collections.Generic.List[string]
    $alreadyPresent = $false
    foreach ($entry in $parts) {
      if ($entry.TrimEnd('\').ToLowerInvariant() -eq $targetNorm) {
        $alreadyPresent = $true
        if (-not $Remove) { $filtered.Add($entry) }
      } else {
        $filtered.Add($entry)
      }
    }
    if (-not $Remove -and -not $alreadyPresent) {
      $filtered.Add($BinDir)
    }
    $nextPath = ($filtered.ToArray()) -join ';'
    if ($nextPath -ne $raw) {
      $envKey.SetValue('Path', $nextPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
      Broadcast-EnvironmentChange
    }
  } finally {
    $envKey.Dispose()
  }
}

function New-PrivateTempDir([string]$Prefix) {
  $dir = Join-Path ([System.IO.Path]::GetTempPath()) ($Prefix + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  try {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
      $user,
      [System.Security.AccessControl.FileSystemRights]::FullControl,
      ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
      [System.Security.AccessControl.PropagationFlags]::None,
      [System.Security.AccessControl.AccessControlType]::Allow
    )
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $dir -AclObject $acl
  } catch {
    # Best effort when running under restricted test accounts.
  }
  return $dir
}

function Test-IsReparsePoint([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return $false }
  $item = Get-Item -LiteralPath $Path -Force
  return [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

function Assert-NoReparseInChain([string]$BaseDir, [string]$RelPath) {
  if (Test-IsReparsePoint $BaseDir) { Fail "Refusing reparse point at $BaseDir" }
  $cur = $BaseDir
  foreach ($part in ($RelPath -split '/')) {
    $cur = Join-Path $cur $part
    if (Test-IsReparsePoint $cur) { Fail "Refusing reparse point in path: $RelPath" }
  }
}

function Test-SafeManifestRelPath([string]$RelPath) {
  if ([string]::IsNullOrWhiteSpace($RelPath)) { return $false }
  if ($RelPath.Contains('\') -or $RelPath.Contains(':') -or $RelPath.StartsWith('/')) { return $false }
  foreach ($part in ($RelPath -split '/')) {
    if ($part -eq '' -or $part -eq '.' -or $part -eq '..') { return $false }
    if ($part.EndsWith('.') -or $part.EndsWith(' ')) { return $false }
    if ($part -match '^(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)') { return $false }
  }
  return $true
}

function Remove-EmptyDirectoriesBottomUp([string]$RootDir, [string[]]$CandidateDirs) {
  $rootFull = [System.IO.Path]::GetFullPath($RootDir).TrimEnd('\')
  $rootPrefix = $rootFull + '\'
  $unique = $CandidateDirs | Select-Object -Unique | Sort-Object { $_.Length } -Descending
  foreach ($dir in $unique) {
    $cur = [System.IO.Path]::GetFullPath($dir).TrimEnd('\')
    while ($cur.Equals($rootFull, [System.StringComparison]::OrdinalIgnoreCase) -or $cur.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
      if (Test-Path -LiteralPath $cur) {
        if (Test-IsReparsePoint $cur) { break }
        $items = @(Get-ChildItem -LiteralPath $cur -Force -ErrorAction SilentlyContinue)
        if ($items.Count -eq 0) {
          try { Remove-Item -LiteralPath $cur -Force -ErrorAction Stop } catch { break }
        } else {
          break
        }
      }
      if ($cur.Equals($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) { break }
      $cur = Split-Path -Parent $cur
    }
  }
}

function Remove-ManifestVersionDir([string]$VersionDir) {
  if (Test-IsReparsePoint $VersionDir) { Fail "Refusing reparse-point version directory: $VersionDir" }
  $manifestPath = Join-Path $VersionDir 'MANIFEST.sha256'
  if (-not (Test-Path -LiteralPath $manifestPath)) { return $false }
  if (Test-IsReparsePoint $manifestPath) { Fail "Refusing reparse-point manifest: $manifestPath" }
  $versionFull = [System.IO.Path]::GetFullPath($VersionDir).TrimEnd('\') + '\'
  $dirs = New-Object System.Collections.Generic.List[string]
  $dirs.Add($VersionDir)
  $lines = Get-Content -LiteralPath $manifestPath -Encoding UTF8
  foreach ($line in $lines) {
    if ($line -match '^[0-9a-f]{64}  (.+)$') {
      $rel = $Matches[1]
      if (-not (Test-SafeManifestRelPath $rel)) {
        Fail "Refusing unsafe path in MANIFEST.sha256: $rel"
      }
      Assert-NoReparseInChain $VersionDir $rel
      $target = [System.IO.Path]::GetFullPath((Join-Path $VersionDir ($rel -replace '/', '\')))
      if (-not $target.StartsWith($versionFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        Fail "Manifest path escaped version directory: $rel"
      }
      if (Test-Path -LiteralPath $target) {
        $item = Get-Item -LiteralPath $target -Force
        if (-not $item.PSIsContainer -and -not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
          Remove-Item -LiteralPath $target -Force
        }
      }
      $parent = Split-Path -Parent $target
      if (-not [string]::IsNullOrEmpty($parent)) { $dirs.Add($parent) }
    }
  }
  Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
  Remove-EmptyDirectoriesBottomUp $VersionDir ($dirs.ToArray())
  return (-not (Test-Path -LiteralPath $VersionDir))
}

function Assert-ManifestValid([string]$VersionDir) {
  $manifestPath = Join-Path $VersionDir 'MANIFEST.sha256'
  if (-not (Test-Path -LiteralPath $manifestPath)) { Fail 'Extracted archive is missing MANIFEST.sha256.' }
  $lines = Get-Content -LiteralPath $manifestPath -Encoding UTF8
  $count = 0
  foreach ($line in $lines) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { Fail 'Malformed line in MANIFEST.sha256.' }
    $expected = $Matches[1].ToLowerInvariant()
    $rel = $Matches[2]
    if (-not (Test-SafeManifestRelPath $rel)) { Fail "Unsafe path in MANIFEST.sha256: $rel" }
    $target = Join-Path $VersionDir ($rel -replace '/', '\')
    if (-not (Test-Path -LiteralPath $target)) { Fail "Missing file listed in MANIFEST.sha256: $rel" }
    $actual = Get-Sha256Hex $target
    if ($actual -ne $expected) { Fail "Manifest checksum mismatch for $rel" }
    $count++
  }
  if ($count -eq 0) { Fail 'MANIFEST.sha256 contains no entries.' }
}

if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
  Fail 'LOCALAPPDATA environment variable is not set.'
}

$InstallRoot = Join-Path (Join-Path $env:LOCALAPPDATA 'Programs') 'BackThought'
$VersionsDir = Join-Path $InstallRoot 'versions'
$BinDir = Join-Path $InstallRoot 'bin'
$LauncherPath = Join-Path $BinDir 'backthought.cmd'
$VaultDefault = if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) { Join-Path $env:USERPROFILE 'BackThought' } else { '%USERPROFILE%\BackThought' }
$ConfigDir = Join-Path $env:LOCALAPPDATA 'BackThought-config'

if ($Uninstall) {
  if (Test-IsReparsePoint $InstallRoot) { Fail "Refusing reparse point at install root: $InstallRoot" }
  if (Test-IsReparsePoint $VersionsDir) { Fail "Refusing reparse point at versions directory: $VersionsDir" }
  if (Test-IsReparsePoint $BinDir) { Fail "Refusing reparse point at bin directory: $BinDir" }
  if (Test-Path -LiteralPath $LauncherPath) {
    $lItem = Get-Item -LiteralPath $LauncherPath -Force
    if (-not $lItem.PSIsContainer -and -not ($lItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
      Remove-Item -LiteralPath $LauncherPath -Force
    }
  }
  $currentMeta = Join-Path $InstallRoot 'current.json'
  if (Test-Path -LiteralPath $currentMeta) {
    if (-not (Test-IsReparsePoint $currentMeta)) { Remove-Item -LiteralPath $currentMeta -Force -ErrorAction SilentlyContinue }
  }
  if (Test-Path -LiteralPath $VersionsDir) {
    foreach ($child in @(Get-ChildItem -LiteralPath $VersionsDir -Directory -Force -ErrorAction SilentlyContinue)) {
      if (Test-IsReparsePoint $child.FullName) { Fail "Refusing reparse-point directory inside versions: $($child.Name)" }
      if (Test-Path -LiteralPath (Join-Path $child.FullName 'MANIFEST.sha256')) {
        [void](Remove-ManifestVersionDir $child.FullName)
      }
    }
  }
  Remove-EmptyDirectoriesBottomUp $InstallRoot @($BinDir, $VersionsDir, $InstallRoot)
  Update-UserPath $BinDir $true
  Write-Output 'BackThought uninstalled. Only manifest-listed files and the BackThought launcher were removed.'
  Write-Output "Untouched vault location (default): $VaultDefault"
  Write-Output "Untouched config location: $ConfigDir"
  exit 0
}

# 1. Check stamped constants and native OS architecture (refuse ARM64 / non-AMD64).
if ($ExpectedVersion -match '^__BACKTHOUGHT_' -or $ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}$') {
  Fail 'This install.ps1 template has not been stamped with a release version and SHA-256.'
}
$arch = Get-NativeArchitecture
if ($arch -ne 'AMD64') {
  Fail "Unsupported Windows architecture '$arch'. BackThought v1 supports Windows x64 (AMD64) only; ARM64 is not supported."
}

# Resolve local archive path (never downloads).
$archiveSource = if ([string]::IsNullOrWhiteSpace($Archive)) {
  Join-Path $PSScriptRoot $ExpectedArchiveName
} else {
  $Archive
}
if (-not (Test-Path -LiteralPath $archiveSource -PathType Leaf)) {
  Fail "Local archive not found: $archiveSource"
}

# Check downgrade refusal before modifying anything.
$currentVersion = $null
$currentMetaPath = Join-Path $InstallRoot 'current.json'
if (Test-Path -LiteralPath $currentMetaPath) {
  try {
    $rawMeta = [System.IO.File]::ReadAllText($currentMetaPath, [System.Text.Encoding]::UTF8)
    if ($rawMeta -match '"version"\s*:\s*"([^"]+)"') { $currentVersion = [string]$Matches[1] }
  } catch { }
}
if (-not [string]::IsNullOrWhiteSpace($currentVersion)) {
  $cmp = Compare-Semver $ExpectedVersion $currentVersion
  if ($cmp -lt 0 -and -not $AllowDowngrade) {
    Fail "Installed BackThought version $currentVersion is newer than $ExpectedVersion. Pass -AllowDowngrade to override."
  }
}

# 2. Copy archive to a new private temp directory, then hash THAT copy.
$tempDir = New-PrivateTempDir 'backthought-inst-'
$stagingDir = $null
try {
  $localCopy = Join-Path $tempDir $ExpectedArchiveName
  Copy-Item -LiteralPath $archiveSource -Destination $localCopy -Force
  $actualHash = Get-Sha256Hex $localCopy
  if ($actualHash -ne $ExpectedSha256.ToLowerInvariant()) {
    Fail "Archive SHA-256 mismatch. Expected $($ExpectedSha256.ToLowerInvariant()), got $actualHash. Nothing was extracted."
  }

  # 3. Extract verified copy into versions\.staging-<random> with path-traversal protection.
  New-Item -ItemType Directory -Path $VersionsDir -Force | Out-Null
  $stagingDir = Join-Path $VersionsDir ('.staging-' + [guid]::NewGuid().ToString('N').Substring(0, 12))
  New-Item -ItemType Directory -Path $stagingDir -Force | Out-Null
  $stagingFull = [System.IO.Path]::GetFullPath($stagingDir).TrimEnd('\') + '\'
  $expectedPrefix = "backthought-$ExpectedVersion-win32-x64/"

  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [System.IO.Compression.ZipFile]::OpenRead($localCopy)
  try {
    foreach ($entry in $zip.Entries) {
      $name = $entry.FullName -replace '\\', '/'
      if ($name.EndsWith('/')) { continue }
      if (-not $name.StartsWith($expectedPrefix, [System.StringComparison]::Ordinal)) {
        Fail "Unexpected entry outside $expectedPrefix in archive."
      }
      $rel = $name.Substring($expectedPrefix.Length)
      if (-not (Test-SafeManifestRelPath $rel)) {
        Fail "Unsafe path in archive: $rel"
      }
      $dest = [System.IO.Path]::GetFullPath((Join-Path $stagingDir ($rel -replace '/', '\')))
      if (-not $dest.StartsWith($stagingFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        Fail 'Archive entry escaped staging directory.'
      }
      $destParent = Split-Path -Parent $dest
      if (-not (Test-Path -LiteralPath $destParent)) {
        New-Item -ItemType Directory -Path $destParent -Force | Out-Null
      }
      [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $dest, $true)
    }
  } finally {
    $zip.Dispose()
  }

  Assert-ManifestValid $stagingDir

  # 4. Run staged `backthought check --json` (must load bundled Node and SQLCipher addon).
  $stagedCmd = Join-Path $stagingDir 'backthought.cmd'
  if (-not (Test-Path -LiteralPath $stagedCmd)) { Fail 'Staged bundle is missing backthought.cmd.' }
  $cmdExe = Join-Path $env:SystemRoot 'System32\cmd.exe'
  $checkProc = Start-Process -FilePath $cmdExe -ArgumentList @('/d', '/s', '/c', "`"`"$stagedCmd`" check --json`"") -NoNewWindow -Wait -PassThru
  if ($checkProc.ExitCode -ne 0) {
    Fail "Staged 'backthought check' failed with exit code $($checkProc.ExitCode). Existing installation was left untouched."
  }

  # 5. Rename into versions\<ver> (same-version repair via rename-aside), then atomically replace bin\backthought.cmd.
  $targetVersionDir = Join-Path $VersionsDir $ExpectedVersion
  $backupDir = $null
  if (Test-Path -LiteralPath $targetVersionDir) {
    $backupDir = Join-Path $VersionsDir ("$ExpectedVersion.old-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    Move-Item -LiteralPath $targetVersionDir -Destination $backupDir
  }
  try {
    Move-Item -LiteralPath $stagingDir -Destination $targetVersionDir
    $stagingDir = $null
  } catch {
    if ($null -ne $backupDir -and (Test-Path -LiteralPath $backupDir) -and -not (Test-Path -LiteralPath $targetVersionDir)) {
      Move-Item -LiteralPath $backupDir -Destination $targetVersionDir -ErrorAction SilentlyContinue
    }
    throw
  }

  New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
  $launcherTmp = Join-Path $BinDir ('.backthought-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.cmd')
  $launcherBody = @(
    '@echo off'
    'setlocal DisableDelayedExpansion'
    "`"%~dp0..\versions\$ExpectedVersion\backthought.cmd`" %* & exit /b"
    ''
  ) -join "`r`n"
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  [System.IO.File]::WriteAllText($launcherTmp, $launcherBody, $utf8NoBom)
  Move-Item -LiteralPath $launcherTmp -Destination $LauncherPath -Force

  $metaTmp = Join-Path $InstallRoot ('.current-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.json')
  [System.IO.File]::WriteAllText($metaTmp, "{`"version`":`"$ExpectedVersion`"}`n", $utf8NoBom)
  Move-Item -LiteralPath $metaTmp -Destination $currentMetaPath -Force

  Update-UserPath $BinDir $false

  # 6. Remove older versions and backup dir (best-effort; leave locked versions for next run).
  if ($null -ne $backupDir -and (Test-Path -LiteralPath $backupDir)) {
    try { [void](Remove-ManifestVersionDir $backupDir) } catch { }
  }
  foreach ($old in @(Get-ChildItem -LiteralPath $VersionsDir -Directory -Force -ErrorAction SilentlyContinue)) {
    if ($old.Name -eq $ExpectedVersion -or $old.Name.StartsWith('.staging-')) { continue }
    if (Test-Path -LiteralPath (Join-Path $old.FullName 'MANIFEST.sha256')) {
      try { [void](Remove-ManifestVersionDir $old.FullName) } catch { }
    }
  }

  Write-Output "Installed BackThought $ExpectedVersion to $targetVersionDir"
  Write-Output "Launcher: $LauncherPath"
  Write-Output 'Open a new terminal and run `backthought check` to verify.'
} finally {
  if ($null -ne $stagingDir -and (Test-Path -LiteralPath $stagingDir)) {
    try {
      if (Test-Path -LiteralPath (Join-Path $stagingDir 'MANIFEST.sha256')) {
        [void](Remove-ManifestVersionDir $stagingDir)
      } else {
        Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
      }
    } catch { }
  }
  if (Test-Path -LiteralPath $tempDir) {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}
