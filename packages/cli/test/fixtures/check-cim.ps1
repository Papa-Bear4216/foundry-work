# Test provider: a mounted volume must beat the drive root, including when its CIM values are null.
function Get-CimInstance {
  param([string]$Namespace, [string]$ClassName)
  switch ($ClassName) {
    'Win32_VideoController' { [pscustomobject]@{ Name = 'Test GPU'; PNPDeviceID = 'PCI\VEN_10DE&DEV_1' } }
    'Win32_Processor' { [pscustomobject]@{ NumberOfCores = 4; NumberOfLogicalProcessors = 8 } }
    'MSFT_Partition' {
      [pscustomobject]@{ DiskNumber = 0; AccessPaths = @('T:\', '\\?\Volume{11111111-1111-1111-1111-111111111111}\') }
      [pscustomobject]@{ DiskNumber = 1; AccessPaths = @('T:\mount\', '\\?\Volume{22222222-2222-2222-2222-222222222222}\') }
    }
    'MSFT_Volume' {
      [pscustomobject]@{ Path = '\\?\Volume{11111111-1111-1111-1111-111111111111}\'; FileSystem = 'FAT32'; SizeRemaining = 99 }
      $free = $(if ($env:CHECK_CIM_MODE -eq 'null') { $null } elseif ($env:CHECK_CIM_MODE -eq 'zero') { 0 } else { 1234 })
      [pscustomobject]@{ Path = '\\?\Volume{22222222-2222-2222-2222-222222222222}\'; FileSystem = 'NTFS'; SizeRemaining = $free }
    }
    'MSFT_Disk' {
      if ($env:CHECK_CIM_MODE -eq 'stall') { Start-Sleep -Seconds 60 }
      [pscustomobject]@{ Number = 0; HealthStatus = 2 }
      $health = $(if ($env:CHECK_CIM_MODE -eq 'null') { $null } else { 0 })
      [pscustomobject]@{ Number = 1; HealthStatus = $health }
    }
    default { throw 'Unexpected CIM class' }
  }
}