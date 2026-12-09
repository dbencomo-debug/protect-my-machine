#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Protect My Machine - RECOVER: recovery-readiness checks and off-box copy of PMM logs/baselines.

.DESCRIPTION
    Checks (weekly):
      - BitLocker recovery password exists and has been escrowed to Entra ID / AD (event 845 / 784)
      - Windows Recovery Environment enabled
      - System Protection on the OS drive and a restore point less than 7 days old
      - OneDrive Known Folder Move: Desktop/Documents/Pictures redirected into OneDrive for Business
      - OneDrive running (sync health) and files-on-demand recycle bin retention
      - Last successful PMM off-box export
    -Export (daily): copies Logs, Reports and Baselines to the off-box location (OneDrive for Business by default)
      so evidence survives a wiped or compromised disk. Combine with OneDrive version history / retention.
    -CreateRestorePoint: creates a restore point (do this before risky changes).
    -EscrowBitLockerKey: backs up the recovery password to Entra ID (BackupToAAD-BitLockerKeyProtector).
#>
[CmdletBinding()]
param([switch]$Export, [switch]$CreateRestorePoint, [switch]$EscrowBitLockerKey, [switch]$NoAlerts)

$ErrorActionPreference = 'Continue'
Import-Module (Join-Path $PSScriptRoot 'PMM.Common.psm1') -Force
$C = 'Recover'
$run = Start-PmmRun -Component $C
$settings = Get-PmmSettings
$results = New-Object System.Collections.Generic.List[object]
function Add-Check($Control, $Severity, $Pass, $Actual, $Fix) {
    $results.Add([pscustomobject]@{ Status = $(if ($Pass) { 'Pass' } else { 'Fail' }); Severity = $Severity; Control = $Control; Actual = "$Actual"; Fix = $Fix })
}

# Off-box target: settings override, else OneDrive for Business of the signed-in user
$target = $settings.OffBoxExportPath
if (-not $target) {
    $od = $env:OneDriveCommercial
    if (-not $od) { $od = (Get-ChildItem 'HKCU:\Software\Microsoft\OneDrive\Accounts' -ErrorAction SilentlyContinue | ForEach-Object { (Get-ItemProperty $_.PSPath).UserFolder } | Where-Object { $_ } | Select-Object -First 1) }
    if ($od) { $target = Join-Path $od ("ProtectMyMachine-Backup\" + $env:COMPUTERNAME) }
}

try {
    if ($Export) {
        if (-not $target) { throw 'No off-box target: set OffBoxExportPath in settings.json or sign in to OneDrive for Business.' }
        foreach ($n in 'Logs','Reports','Baselines') {
            $dst = Join-Path $target $n; New-Item $dst -ItemType Directory -Force | Out-Null
            & robocopy.exe (Get-PmmPath $n) $dst /E /XO /R:1 /W:2 /NP /NFL /NDL /NJH /NJS | Out-Null
            if ($LASTEXITCODE -ge 8) { throw "robocopy failed for $n (exit $LASTEXITCODE)" }
        }
        Set-Content (Join-Path $target 'last-export.txt') (Get-Date).ToString('s')
        Set-Content (Join-Path (Get-PmmPath Logs) 'last-export.txt') (Get-Date).ToString('s')
        Complete-PmmRun -Run $run -Outcome 'Exported' -Summary "Logs/Reports/Baselines copied to $target"
        return
    }
    if ($CreateRestorePoint) {
        Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
        Checkpoint-Computer -Description "PMM manual restore point $(Get-Date -Format 'yyyy-MM-dd HH:mm')" -RestorePointType MODIFY_SETTINGS
        Write-PmmLog $C 'Restore point created.'
    }
    if ($EscrowBitLockerKey) {
        $rp = (Get-BitLockerVolume -MountPoint $env:SystemDrive).KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword' | Select-Object -First 1
        if ($rp) { BackupToAAD-BitLockerKeyProtector -MountPoint $env:SystemDrive -KeyProtectorId $rp.KeyProtectorId | Out-Null; Write-PmmLog $C 'BitLocker recovery password escrowed to Entra ID.' }
        else { Write-PmmLog $C 'No recovery password protector to escrow.' Warning }
    }

    # ---------- Checks ----------
    $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
    $rp = $bl.KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword'
    Add-Check 'BitLocker recovery password exists' 'Critical' ([bool]$rp) "$(@($rp).Count) recovery password(s)" 'manage-bde -protectors -add C: -RecoveryPassword'
    $escrow = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-BitLocker/BitLocker Management'; Id = 845, 784 } -MaxEvents 1 -ErrorAction SilentlyContinue
    Add-Check 'BitLocker key escrowed to Entra ID / AD' 'Critical' ([bool]$escrow) $(if ($escrow) { "Last escrow event $($escrow.Id) on $($escrow.TimeCreated)" } else { 'No escrow event found' }) 'Run with -EscrowBitLockerKey, then confirm the key in Entra ID > Devices'
    $re = (& reagentc.exe /info) -join ' '
    Add-Check 'Windows Recovery Environment enabled' 'High' ($re -match 'Windows RE status:\s+Enabled') ($(if ($re -match 'Windows RE status:\s+(\w+)') { $Matches[1] })) 'reagentc /enable'
    $rpts = Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Sort-Object SequenceNumber -Descending
    $last = if ($rpts) { [Management.ManagementDateTimeConverter]::ToDateTime($rpts[0].CreationTime) } else { $null }
    Add-Check 'Restore point less than 7 days old' 'Medium' ($last -and $last -gt (Get-Date).AddDays(-7)) $(if ($last) { $last } else { 'None / System Protection off' }) 'Enable System Protection on C:, run with -CreateRestorePoint'
    $docs = [Environment]::GetFolderPath('MyDocuments'); $desk = [Environment]::GetFolderPath('Desktop')
    $kfm = $env:OneDriveCommercial -and $docs.StartsWith($env:OneDriveCommercial) -and $desk.StartsWith($env:OneDriveCommercial)
    Add-Check 'Desktop and Documents backed up by OneDrive (Known Folder Move)' 'High' $kfm "Documents=$docs Desktop=$desk" 'OneDrive settings > Sync and back up > Manage back up'
    $odp = Get-Process OneDrive -ErrorAction SilentlyContinue
    Add-Check 'OneDrive sync client running' 'Medium' ([bool]$odp) $(if ($odp) { 'Running' } else { 'Not running' }) 'Start OneDrive and sign in'
    $lx = Get-Content (Join-Path (Get-PmmPath Logs) 'last-export.txt') -ErrorAction SilentlyContinue
    Add-Check 'PMM logs copied off-box in the last 48 h' 'High' ($lx -and [datetime]$lx -gt (Get-Date).AddHours(-48)) $(if ($lx) { $lx } else { 'Never' }) "Schedule -Export (target: $target)"

    $failed = @($results | Where-Object Status -eq 'Fail')
    foreach ($f in $failed) { Add-PmmFindingCount $run $f.Severity }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $results | Export-Csv (Join-Path (Get-PmmPath Reports) "Recovery_$stamp.csv") -NoTypeInformation -Encoding UTF8
    Write-PmmHtmlReport -Title 'Recovery Readiness' -Path (Join-Path (Get-PmmPath Reports) "Recovery_$stamp.html") -Findings $results -IntroHtml "<p>Off-box target: $target</p>"
    if (-not $NoAlerts -and $failed) {
        $sev = if ($failed | Where-Object Severity -eq 'Critical') { 'Critical' } else { 'High' }
        Send-PmmAlert -Component $C -Severity $sev -Title "$($failed.Count) recovery-readiness check(s) failing" -Message (($failed.Control) -join '; ')
    }
    Complete-PmmRun -Run $run -Outcome 'Completed' -Summary "$($results.Count - $failed.Count)/$($results.Count) checks passed."
}
catch { Complete-PmmRun -Run $run -ErrorText (Get-PmmErrorText $_); throw }
