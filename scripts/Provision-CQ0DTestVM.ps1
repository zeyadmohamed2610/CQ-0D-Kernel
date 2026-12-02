<#
.SYNOPSIS
    Provisions an isolated Windows 11 x64 Hyper-V Generation 2 test VM for
    CQ-0D Milestone 002 validation under D:\VMs\CQ0D-Win11-Test.

.DESCRIPTION
    Creates only Hyper-V VM and dynamic VHDX artifacts under
    D:\VMs\CQ0D-Win11-Test after displaying a full configuration summary and
    requiring explicit interactive confirmation.

    Initial provisioning preserves Secure Boot (On, MicrosoftWindows) and
    Guest VSM (vTPM + VirtualizationBasedSecurityOptOut = $false) without
    exposing nested virtualization extensions. A separate test-signing profile
    (disabling guest Secure Boot inside the VM for self-signed driver loading)
    is documented in tests\acceptance\RUNTIME_VALIDATION_PLAN.md.

    Does NOT modify host BCD, Secure Boot, VBS, HVCI, or Defender settings.
    Does NOT install Windows, configure guest BCD, create certificates, sign
    drivers, or load CQ0DCore.sys.

.PARAMETER Windows11IsoPath
    Mandatory path to a valid Windows 11 x64 installation ISO image.

.PARAMETER VMName
    Hyper-V VM name. Defaults to 'CQ0D-Win11-Test'.

.PARAMETER SwitchName
    Optional Hyper-V virtual switch name. If omitted, uses 'Default Switch'
    if present, or creates the VM without a network adapter attached.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$Windows11IsoPath,

    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$VMName = 'CQ0D-Win11-Test',

    [Parameter(Mandatory = $false)]
    [string]$SwitchName = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Fixed isolated VM layout strictly under D:\VMs\CQ0D-Win11-Test
$VmRoot                   = 'D:\VMs\CQ0D-Win11-Test'
$VhdxDir                  = Join-Path $VmRoot 'Virtual Hard Disks'
$VhdxPath                 = Join-Path $VhdxDir "$VMName.vhdx"
$SnapshotDir              = Join-Path $VmRoot 'Snapshots'
$SmartPagingDir           = Join-Path $VmRoot 'SmartPaging'

$MemoryBytes              = 4096MB
$VhdxMaxGB                = 80
$VhdxSizeBytes            = 80GB
$CpuCount                 = 2

# Dynamic VHDX does not pre-allocate 80 GB upfront:
# - MinimumInitialFreeGB (35 GB): hard gate for base OS + pagefile + initial checkpoint/dump.
# - TightSpaceWarningGB (55 GB): warns of tight headroom during active testing/checkpoints.
# - RecommendedHeadroomGB (95 GB): 80 GB max expansion + 15 GB for checkpoints & kernel dumps.
$MinimumInitialFreeGB     = 35
$TightSpaceWarningGB      = 55
$RecommendedHeadroomGB    = $VhdxMaxGB + 15

# 1. Require elevated Administrator PowerShell session.
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Elevated Administrator PowerShell session is required to provision a Hyper-V VM.'
}

# 2. Import Hyper-V module and verify required management commands exist.
Import-Module Hyper-V -ErrorAction Stop
$requiredCmds = @(
    'Get-VMHostSupportedVersion',
    'Get-VM',
    'New-VM',
    'Set-VM',
    'Remove-VM',
    'Get-VMProcessor',
    'Set-VMProcessor',
    'Set-VMMemory',
    'New-VHD',
    'Add-VMHardDiskDrive',
    'Add-VMDvdDrive',
    'Set-VMFirmware',
    'Get-VMKeyProtector',
    'Set-VMKeyProtector',
    'Enable-VMTPM',
    'Get-VMSecurity',
    'Set-VMSecurity',
    'Get-VMSwitch'
)
foreach ($cmdName in $requiredCmds) {
    if (-not (Get-Command -Name $cmdName -ErrorAction SilentlyContinue)) {
        throw "Required Hyper-V command '$cmdName' was not found. Ensure Hyper-V PowerShell tools are enabled."
    }
}

# 3. Validate Windows 11 ISO path.
$resolvedIso = Resolve-Path -LiteralPath $Windows11IsoPath -ErrorAction SilentlyContinue
if (-not $resolvedIso -or -not (Test-Path -LiteralPath $resolvedIso.Path -PathType Leaf)) {
    throw "Windows 11 ISO file not found: $Windows11IsoPath"
}
$IsoPath = $resolvedIso.Path
if ([System.IO.Path]::GetExtension($IsoPath).ToLowerInvariant() -ne '.iso') {
    throw "Specified installation media does not have an .iso extension: $IsoPath"
}

# 4. Verify D: drive exists and evaluate dynamic-storage preflight thresholds.
$volD = Get-Volume -DriveLetter 'D' -ErrorAction SilentlyContinue
if (-not $volD) {
    throw 'Drive D: was not found.'
}
$freeGB = [math]::Round(($volD.SizeRemaining / 1GB), 2)
if ($freeGB -lt $MinimumInitialFreeGB) {
    throw "Insufficient free space on D: ($freeGB GB free; at least $MinimumInitialFreeGB GB required for initial dynamic Windows 11 install, pagefile, and dump/checkpoint baseline)."
}

$storageWarnings = New-Object System.Collections.Generic.List[string]
if ($freeGB -lt $TightSpaceWarningGB) {
    $storageWarnings.Add("Low free space on D: ($freeGB GB free). Multiple checkpoints, MEMORY.DMP kernel crash dumps, and VHDX growth may exhaust D:.")
} elseif ($freeGB -lt $RecommendedHeadroomGB) {
    $storageWarnings.Add("D: has $freeGB GB free, which covers initial dynamic usage but is below the $RecommendedHeadroomGB GB headroom recommended for full $VhdxMaxGB GB VHDX expansion + checkpoints + kernel crash dumps.")
}

# 5. Refuse to overwrite any existing VM or VHDX/folder under D:\VMs\CQ0D-Win11-Test.
# Use -ErrorAction Stop so WMI/permission errors are never mistaken for VM absence.
$existingVm = @(Get-VM -ErrorAction Stop | Where-Object { $_.Name -eq $VMName })
if ($existingVm.Count -gt 0) {
    throw "A Hyper-V VM named '$VMName' already exists. Refusing to overwrite."
}
if (Test-Path -LiteralPath $VhdxPath) {
    throw "Target VHDX already exists at '$VhdxPath'. Refusing to overwrite."
}
if (Test-Path -LiteralPath $VmRoot) {
    throw "Target VM directory already exists at '$VmRoot'. Refusing to overwrite."
}

# 6. Check host-supported VM configuration versions (select default or highest supported).
$supportedVersions = @(Get-VMHostSupportedVersion -ErrorAction Stop | Sort-Object { $_.Version } -Descending)
if ($supportedVersions.Count -eq 0) {
    throw 'Unable to determine host-supported Hyper-V VM configuration versions.'
}
$defaultVerObj = $supportedVersions | Where-Object { $_.IsDefault } | Select-Object -First 1
if (-not $defaultVerObj) {
    $defaultVerObj = $supportedVersions[0]
}
$vmVersion       = $defaultVerObj.Version
$vmVersionString = $vmVersion.ToString()

# 7. Resolve optional virtual switch without modifying host switches.
$selectedSwitch = $null
if (-not [string]::IsNullOrWhiteSpace($SwitchName)) {
    $sw = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
    if (-not $sw) {
        throw "Requested Hyper-V switch '$SwitchName' does not exist."
    }
    $selectedSwitch = $sw.Name
} else {
    $defaultSw = Get-VMSwitch -Name 'Default Switch' -ErrorAction SilentlyContinue
    if ($defaultSw) {
        $selectedSwitch = $defaultSw.Name
    }
}

# 8. Display provisioning summary and require explicit confirmation.
Write-Host ''
Write-Host '=== CQ-0D Isolated Test VM Provisioning Summary ===' -ForegroundColor Cyan
Write-Host "  VM Name               : $VMName"
Write-Host '  Hypervisor            : Hyper-V Generation 2 (Guest VSM enabled; nested virt NOT exposed)'
Write-Host "  Configuration Version : $vmVersionString"
Write-Host "  vCPUs                 : $CpuCount"
Write-Host "  Memory                : $($MemoryBytes / 1MB) MB (Static)"
Write-Host "  VHDX                  : $VhdxPath ($VhdxMaxGB GB max capacity, Dynamic - allocates on demand)"
Write-Host "  VM Root / Checkpoints : $VmRoot"
Write-Host "  D: Free Space         : $freeGB GB (hard min: $MinimumInitialFreeGB GB; full-expansion headroom: $RecommendedHeadroomGB GB)"
Write-Host "  Virtual Switch        : $(if ($selectedSwitch) { $selectedSwitch } else { '<None - Disconnected>' })"
Write-Host "  Windows 11 ISO        : $IsoPath"
Write-Host '  Initial Firmware      : Secure Boot ON (MicrosoftWindows) for Windows 11 + HVCI baseline'
Write-Host '  Virtual Security      : Local Key Protector + vTPM enabled; VirtualizationBasedSecurityOptOut = $false'
Write-Host '  Host Modifications    : NONE (host BCD, Secure Boot, VBS, HVCI, Defender untouched)'
foreach ($warn in $storageWarnings) {
    Write-Warning $warn
}
Write-Host ''

$confirmation = Read-Host "Type 'CREATE' to provision this VM, or anything else to abort"
if ($confirmation -cne 'CREATE') {
    Write-Host 'Aborted by operator. No VM or disk resources were created.' -ForegroundColor Yellow
    return
}

# 9. Provision VM and VHDX strictly under D:\VMs\CQ0D-Win11-Test with ownership-verified rollback.
$ownedRootDirPath = $null
$ownedVhdxPath    = $null
$ownedVmId        = $null
$vmCreateInFlight = $false

try {
    # Create ONLY the root directory without -Force so concurrent creation fails atomically,
    # then record ownership immediately before creating subdirectories.
    $createdRootDir   = New-Item -ItemType Directory -Path $VmRoot -ErrorAction Stop
    $ownedRootDirPath = $createdRootDir.FullName

    New-Item -ItemType Directory -Path $VhdxDir, $SnapshotDir, $SmartPagingDir -ErrorAction Stop | Out-Null

    $newVhdx = New-VHD -Path $VhdxPath -SizeBytes $VhdxSizeBytes -Dynamic -ErrorAction Stop
    if ($null -eq $newVhdx -or [string]::IsNullOrWhiteSpace($newVhdx.Path)) {
        throw "New-VHD did not return a valid VHD object path for '$VhdxPath'."
    }
    $ownedVhdxPath = $newVhdx.Path

    $newVmParams = @{
        Name               = $VMName
        Generation         = 2
        Version            = $vmVersion
        MemoryStartupBytes = $MemoryBytes
        Path               = $ownedRootDirPath
        NoVHD              = $true
        ErrorAction        = 'Stop'
    }
    if ($selectedSwitch) {
        $newVmParams['SwitchName'] = $selectedSwitch
    }

    $vmCreateInFlight = $true
    $createdVm = New-VM @newVmParams
    if ($null -eq $createdVm -or -not ($createdVm -is [Microsoft.HyperV.PowerShell.VirtualMachine]) -or $createdVm.Id -eq [Guid]::Empty) {
        throw "New-VM did not return a valid VirtualMachine object with a non-empty Id for '$VMName'."
    }
    $ownedVmId        = $createdVm.Id
    $vmCreateInFlight = $false

    Set-VM -VMName $VMName `
        -SnapshotFileLocation $SnapshotDir `
        -SmartPagingFilePath $SmartPagingDir `
        -CheckpointType Standard `
        -AutomaticCheckpointsEnabled $false `
        -Notes 'CQ-0D Milestone 002 isolated driver validation VM (Gen2 Guest VSM).' `
        -ErrorAction Stop

    Set-VMMemory -VMName $VMName -DynamicMemoryEnabled $false -StartupBytes $MemoryBytes -ErrorAction Stop
    Set-VMProcessor -VMName $VMName -Count $CpuCount -ErrorAction Stop

    Add-VMHardDiskDrive -VMName $VMName -Path $ownedVhdxPath -ErrorAction Stop
    $dvd = Add-VMDvdDrive -VMName $VMName -Path $IsoPath -Passthru -ErrorAction Stop

    # Keep Secure Boot enabled for the initial Windows 11 installation and HVCI baseline.
    Set-VMFirmware -VMName $VMName `
        -EnableSecureBoot On `
        -SecureBootTemplate 'MicrosoftWindows' `
        -FirstBootDevice $dvd `
        -ErrorAction Stop

    # Explicit local key protector initialization and verification before Enable-VMTPM.
    # -Passthru returns the VirtualMachine object (not key protector bytes).
    $vmWithKp = Set-VMKeyProtector -VMName $VMName -NewLocalKeyProtector -Passthru -ErrorAction Stop
    if ($null -eq $vmWithKp -or -not ($vmWithKp -is [Microsoft.HyperV.PowerShell.VirtualMachine]) -or $vmWithKp.Id -ne $ownedVmId) {
        throw "Set-VMKeyProtector -NewLocalKeyProtector -Passthru did not return the expected VirtualMachine object (expected Id '$ownedVmId')."
    }

    # Accept ONLY non-empty byte[] OR a non-string IEnumerable whose elements are all System.Byte.
    $configuredKeyProtector = Get-VMKeyProtector -VMName $VMName -ErrorAction Stop
    if ($null -eq $configuredKeyProtector) {
        throw "Key protector verification failed for VM '$VMName': Get-VMKeyProtector returned null. Enable-VMTPM was not called."
    }

    [byte[]]$kpBytes = $null
    if ($configuredKeyProtector -is [byte[]]) {
        $kpBytes = $configuredKeyProtector
    } elseif (($configuredKeyProtector -is [System.Collections.IEnumerable]) -and -not ($configuredKeyProtector -is [string])) {
        $byteList = New-Object System.Collections.Generic.List[byte]
        foreach ($elem in $configuredKeyProtector) {
            if ($null -eq $elem -or -not ($elem -is [byte])) {
                $elemType = if ($null -eq $elem) { '<null>' } else { $elem.GetType().FullName }
                throw "Key protector verification failed for VM '$VMName': Unexpected element type '$elemType' in collection (expected System.Byte). Enable-VMTPM was not called."
            }
            $byteList.Add([byte]$elem)
        }
        $kpBytes = $byteList.ToArray()
    } else {
        $actualType = $configuredKeyProtector.GetType().FullName
        throw "Key protector verification failed for VM '$VMName': Expected byte[] or System.Byte collection, got '$actualType'. Enable-VMTPM was not called."
    }

    if ($null -eq $kpBytes -or $kpBytes.Length -le 0) {
        throw "Key protector verification failed for VM '$VMName': Get-VMKeyProtector returned zero-length protector data. Enable-VMTPM was not called."
    }
    Write-Host "  Local key protector data present (byte[] length: $($kpBytes.Length) bytes; contents withheld; semantic validity requires Enable-VMTPM)."

    # Only after verifying non-empty key protector bytes: enable vTPM.
    # Note: byte[] length alone does not prove semantic validity; Enable-VMTPM and TpmEnabled remain mandatory.
    Enable-VMTPM -VMName $VMName -ErrorAction Stop

    # Verify vTPM is enabled immediately before continuing security configuration.
    $secAfterTpm = Get-VMSecurity -VMName $VMName -ErrorAction Stop
    if (-not $secAfterTpm.TpmEnabled) {
        throw "Post-enable verification failed for VM '$VMName': (Get-VMSecurity -VMName '$VMName').TpmEnabled is False."
    }

    # Allow Guest VBS (Guest VSM) without exposing nested virtualization extensions.
    Set-VMSecurity -VMName $VMName -VirtualizationBasedSecurityOptOut $false -ErrorAction Stop

    # Final post-create verification of security and isolation invariants.
    $secState  = Get-VMSecurity -VMName $VMName -ErrorAction Stop
    $procState = Get-VMProcessor -VMName $VMName -ErrorAction Stop
    if (-not $secState.TpmEnabled) {
        throw "Post-create check failed for VM '$VMName': Virtual TPM is not enabled."
    }
    if ($secState.VirtualizationBasedSecurityOptOut) {
        throw "Post-create check failed for VM '$VMName': VirtualizationBasedSecurityOptOut is unexpectedly True."
    }
    if ($procState.ExposeVirtualizationExtensions) {
        throw "Post-create check failed for VM '$VMName': Nested virtualization extensions were unexpectedly exposed."
    }
} catch {
    $provisionError = $_
    Write-Host ''
    Write-Host "Provisioning failed: $($provisionError.Exception.Message)" -ForegroundColor Red

    $rollbackSucceeded     = New-Object System.Collections.Generic.List[string]
    $rollbackFailed        = New-Object System.Collections.Generic.List[string]
    $rollbackIndeterminate = New-Object System.Collections.Generic.List[string]
    $blockFolderCleanup    = $false

    # 1) Handle VM rollback strictly by verified Id ownership.
    if ($null -ne $ownedVmId) {
        try {
            $matchedVm = @(Get-VM -ErrorAction Stop | Where-Object { $_.Id -eq $ownedVmId })
            if ($matchedVm.Count -eq 1) {
                Remove-VM -VM $matchedVm[0] -Force -ErrorAction Stop
                $remainingVm = @(Get-VM -ErrorAction Stop | Where-Object { $_.Id -eq $ownedVmId })
                if ($remainingVm.Count -gt 0) {
                    $rollbackFailed.Add("VM Id '$ownedVmId' ('$VMName') is still registered after Remove-VM.")
                    $blockFolderCleanup = $true
                } else {
                    $rollbackSucceeded.Add("Confirmed removal of VM '$VMName' (Id: $ownedVmId).")
                }
            } elseif ($matchedVm.Count -eq 0) {
                $rollbackSucceeded.Add("Confirmed VM with owned Id '$ownedVmId' is no longer registered.")
            } else {
                $rollbackFailed.Add("Unexpected multiple VMs matched Id '$ownedVmId'; refusing automated removal.")
                $blockFolderCleanup = $true
            }
        } catch {
            $rollbackFailed.Add("Failed to verify/remove VM with owned Id '$ownedVmId': $($_.Exception.Message)")
            $blockFolderCleanup = $true
        }
    } elseif ($vmCreateInFlight) {
        # New-VM failed before returning a VM object with an identifiable Id.
        # Do NOT delete any VM by name automatically.
        $blockFolderCleanup = $true
        $observedByName = $null
        try {
            $observedByName = @(Get-VM -ErrorAction Stop | Where-Object { $_.Name -eq $VMName })
            if ($observedByName.Count -gt 0) {
                $ids = ($observedByName | ForEach-Object { $_.Id.ToString() }) -join ', '
                $rollbackIndeterminate.Add("New-VM failed before returning an owned VM Id, and VM(s) named '$VMName' now appear in Hyper-V (Id: $ids). Automated deletion by name was skipped; inspect manually and remove if from this failed attempt.")
            } else {
                $rollbackIndeterminate.Add("New-VM failed before returning an owned VM Id. No VM named '$VMName' was observed in Get-VM, but automated cleanup of VM artifacts is left for manual verification.")
            }
        } catch {
            $rollbackIndeterminate.Add("New-VM failed before returning an owned VM Id, and querying Hyper-V failed ($($_.Exception.Message)). Manual inspection of Hyper-V and '$ownedRootDirPath' is required.")
        }
    }

    # 2) Handle VHDX rollback ONLY if the file resides inside a root directory owned by this run.
    if (-not $blockFolderCleanup -and $null -ne $ownedRootDirPath) {
        $ownedRootPrefix = $ownedRootDirPath.TrimEnd('\') + '\'
        $vhdxToClean = if ($null -ne $ownedVhdxPath) { $ownedVhdxPath } else { $VhdxPath }
        $isOwnedVhdxLocation = $vhdxToClean.StartsWith($ownedRootPrefix, [System.StringComparison]::OrdinalIgnoreCase)

        if ($isOwnedVhdxLocation -and (Test-Path -LiteralPath $vhdxToClean)) {
            try {
                Remove-Item -LiteralPath $vhdxToClean -Force -ErrorAction Stop
                if (Test-Path -LiteralPath $vhdxToClean) {
                    $rollbackFailed.Add("Owned VHDX '$vhdxToClean' still exists after Remove-Item.")
                } else {
                    $rollbackSucceeded.Add("Confirmed removal of owned VHDX '$vhdxToClean'.")
                }
            } catch {
                $rollbackFailed.Add("Failed to remove owned VHDX '$vhdxToClean': $($_.Exception.Message)")
            }
        }
    } elseif ($blockFolderCleanup -and $null -ne $ownedVhdxPath -and (Test-Path -LiteralPath $ownedVhdxPath)) {
        $rollbackIndeterminate.Add("Owned VHDX '$ownedVhdxPath' was retained pending manual resolution of VM ownership/removal.")
    }

    # 3) Handle root directory rollback ONLY if created and owned by this run and no VM lock/ambiguity remains.
    if (-not $blockFolderCleanup -and $null -ne $ownedRootDirPath -and (Test-Path -LiteralPath $ownedRootDirPath)) {
        try {
            Remove-Item -LiteralPath $ownedRootDirPath -Recurse -Force -ErrorAction Stop
            if (Test-Path -LiteralPath $ownedRootDirPath) {
                $rollbackFailed.Add("Owned directory '$ownedRootDirPath' still exists after Remove-Item.")
            } else {
                $rollbackSucceeded.Add("Confirmed removal of owned directory '$ownedRootDirPath'.")
            }
        } catch {
            $rollbackFailed.Add("Failed to remove owned directory '$ownedRootDirPath': $($_.Exception.Message)")
        }
    } elseif ($blockFolderCleanup -and $null -ne $ownedRootDirPath -and (Test-Path -LiteralPath $ownedRootDirPath)) {
        $rollbackIndeterminate.Add("Owned directory '$ownedRootDirPath' was retained pending manual inspection of partial VM registration.")
    }

    if ($rollbackSucceeded.Count -gt 0) {
        Write-Host 'Rollback succeeded for:' -ForegroundColor Yellow
        foreach ($item in $rollbackSucceeded) {
            Write-Host "  - $item" -ForegroundColor Yellow
        }
    }
    if ($rollbackFailed.Count -gt 0) {
        Write-Host 'Rollback FAILED for:' -ForegroundColor Red
        foreach ($item in $rollbackFailed) {
            Write-Host "  - $item" -ForegroundColor Red
        }
    }
    if ($rollbackIndeterminate.Count -gt 0) {
        Write-Host 'Rollback INDETERMINATE (manual inspection required):' -ForegroundColor Magenta
        foreach ($item in $rollbackIndeterminate) {
            Write-Host "  - $item" -ForegroundColor Magenta
        }
    }
    if ($rollbackSucceeded.Count -eq 0 -and $rollbackFailed.Count -eq 0 -and $rollbackIndeterminate.Count -eq 0) {
        Write-Host 'No resources owned by this run were present to roll back.' -ForegroundColor Yellow
    }

    throw $provisionError
}

Write-Host ''
Write-Host "VM '$VMName' provisioned successfully under '$VmRoot'." -ForegroundColor Green
Write-Host 'Next manual steps (see tests\acceptance\RUNTIME_VALIDATION_PLAN.md):'
Write-Host '  1. Start the VM and install Windows 11 x64 (Secure Boot ON baseline).'
Write-Host '  2. Enable Guest VBS & Memory Integrity (HVCI), verify VirtualizationBasedSecurityStatus = 2, SecurityServicesRunning includes 2, HVCIEnabled = 1, and take checkpoint Clean-Base-HVCI.'
Write-Host '  3. Switch to the separate test-signing profile inside the VM (disable guest Secure Boot if required for testsigning on), verify TESTSIGNING + VBS/HVCI after reboot.'
Write-Host '  4. Run Stage A basic driver tests (without Driver Verifier), take checkpoint Post-StageA-Pre-Verifier, then run Stage B under Driver Verifier.'
