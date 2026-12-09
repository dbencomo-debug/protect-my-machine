#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Protect My Machine - installer: deploys the PMM scripts, locks down their folder, creates the first
    baselines and schedules every job in Task Scheduler under \ProtectMyMachine\.

.DESCRIPTION
    Schedule (local time)                         Domain
      07:30 daily   Get-PMMInventory               IDENTIFY
      07:40 daily   Test-PMMHardening              PROTECT
      07:50 daily + at logon  Watch-PMMPersistence  DETECT
      every 4 h     Watch-PMMCriticalFolders       DETECT (file integrity)
      08:10 daily   Invoke-PMMLogAnalysis          DETECT
      08:30 daily   Invoke-PMMBehaviorAnalysis     DETECT
      09:00 daily   Invoke-DailyPatchCheck         PROTECT (its own task, confirm before patching)
      Tue 12:30     Update-PMMApplications         PROTECT (third-party apps, confirm before updating)
      Mon 09:15     Test-PMMRecoveryReadiness      RECOVER
      18:00 daily   Test-PMMRecoveryReadiness -Export   RECOVER (off-box copy of logs)
      10:00 daily   Test-PMMHealth -Quick          GOVERN (is the solution itself healthy?)

.PARAMETER DetectionAsSystem
    Run the unattended detection jobs as SYSTEM (they run even when nobody is logged on). Alerts then
    reach you via the event log and the Teams webhook only (no pop-ups). Default: your account, elevated.
.PARAMETER CertificateThumbprint
    Code-signing certificate (CurrentUser\My or LocalMachine\My) used to sign every script, so you can
    enforce an AllSigned execution policy.
.PARAMETER Unregister
    Remove all PMM scheduled tasks (files and logs are kept).
#>
[CmdletBinding()]
param([switch]$DetectionAsSystem, [string]$CertificateThumbprint, [switch]$Unregister, [switch]$SkipBaselines)

$ErrorActionPreference = 'Stop'
$src  = $PSScriptRoot
$root = Join-Path $env:ProgramData 'ProtectMyMachine'
$scriptsDst = Join-Path $root 'Scripts'
$configDst  = Join-Path $root 'Config'
$taskPath   = '\ProtectMyMachine\'

if ($Unregister) {
    Get-ScheduledTask -TaskPath $taskPath -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
    Write-Host 'All Protect My Machine scheduled tasks removed. Files and logs kept in' $root -ForegroundColor Yellow
    return
}

# 1. Deploy files
New-Item $scriptsDst, $configDst -ItemType Directory -Force | Out-Null
Copy-Item (Join-Path $src '*.ps1'), (Join-Path $src '*.psm1') $scriptsDst -Force
$cfgSrc = Join-Path (Split-Path $src) 'Config'
if (Test-Path $cfgSrc) {
    Get-ChildItem $cfgSrc -File | ForEach-Object {
        $d = Join-Path $configDst $_.Name
        if ($_.Name -eq 'settings.json' -and (Test-Path $d)) { Write-Host 'Keeping existing settings.json' } else { Copy-Item $_.FullName $d -Force }
    }
}
Import-Module (Join-Path $scriptsDst 'PMM.Common.psm1') -Force
Initialize-PmmFolders          # SYSTEM/Administrators full control, Users read-only
Write-Host "Deployed to $root and locked down (standard users: read-only)." -ForegroundColor Green

# 2. Optional code signing
if ($CertificateThumbprint) {
    $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert | Where-Object Thumbprint -eq $CertificateThumbprint | Select-Object -First 1
    if (-not $cert) { throw "Code-signing certificate $CertificateThumbprint not found." }
    Get-ChildItem $scriptsDst -Include *.ps1, *.psm1 -Recurse | ForEach-Object {
        Set-AuthenticodeSignature -FilePath $_.FullName -Certificate $cert -TimestampServer 'http://timestamp.digicert.com' -HashAlgorithm SHA256 | Out-Null
    }
    Write-Host 'All scripts signed. Consider: Set-ExecutionPolicy AllSigned -Scope LocalMachine' -ForegroundColor Green
}

# 3. Scheduled tasks
$userId = "$env:USERDOMAIN\$env:USERNAME"
$userPrincipal   = New-ScheduledTaskPrincipal -UserId $userId -LogonType Interactive -RunLevel Highest
$systemPrincipal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 3)

function Add-PmmTask {
    param([string]$Name, [string]$Script, [string]$Arguments = '', $Trigger, [switch]$Interactive)
    $file = Join-Path $scriptsDst $Script
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$file`" $Arguments".Trim()
    $principal = if ($DetectionAsSystem -and -not $Interactive) { $systemPrincipal } else { $userPrincipal }
    Register-ScheduledTask -TaskPath $taskPath -TaskName $Name -Action $action -Trigger $Trigger -Principal $principal -Settings $settings `
        -Description "Protect My Machine - $Script $Arguments" -Force | Out-Null
    Write-Host ("  {0,-22} {1}" -f $Name, $(if ($principal -eq $systemPrincipal) { 'SYSTEM' } else { $userId }))
}

Write-Host 'Registering scheduled tasks:'
$every4h = New-ScheduledTaskTrigger -Once -At (Get-Date -Hour 8 -Minute 0 -Second 0) -RepetitionInterval (New-TimeSpan -Hours 4) -RepetitionDuration (New-TimeSpan -Days 3650)
$logonT  = New-ScheduledTaskTrigger -AtLogOn -User $userId; $logonT.Delay = 'PT5M'
Add-PmmTask 'Inventory'      'Get-PMMInventory.ps1'           ''        (New-ScheduledTaskTrigger -Daily -At 07:30)
Add-PmmTask 'Hardening'      'Test-PMMHardening.ps1'          ''        (New-ScheduledTaskTrigger -Daily -At 07:40)
Add-PmmTask 'Persistence'    'Watch-PMMPersistence.ps1'       ''        @((New-ScheduledTaskTrigger -Daily -At 07:50), $logonT)
Add-PmmTask 'FileIntegrity'  'Watch-PMMCriticalFolders.ps1'   ''        $every4h
Add-PmmTask 'LogAnalysis'    'Invoke-PMMLogAnalysis.ps1'      ''        (New-ScheduledTaskTrigger -Daily -At 08:10)
Add-PmmTask 'Behavior'       'Invoke-PMMBehaviorAnalysis.ps1' ''        (New-ScheduledTaskTrigger -Daily -At 08:30)
Add-PmmTask 'AppUpdates'     'Update-PMMApplications.ps1'     ''        (New-ScheduledTaskTrigger -Weekly -DaysOfWeek Tuesday -At 12:30) -Interactive
Add-PmmTask 'Recovery'       'Test-PMMRecoveryReadiness.ps1'  ''        (New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At 09:15) -Interactive
Add-PmmTask 'OffBoxExport'   'Test-PMMRecoveryReadiness.ps1'  '-Export' (New-ScheduledTaskTrigger -Daily -At 18:00) -Interactive
if (Test-Path (Join-Path $scriptsDst 'Test-PMMHealth.ps1')) {
    Add-PmmTask 'HealthCheck'  'Test-PMMHealth.ps1'             '-Quick'  (New-ScheduledTaskTrigger -Daily -At 10:00)
}
if (Test-Path (Join-Path $scriptsDst 'Invoke-DailyPatchCheck.ps1')) {
    & (Join-Path $scriptsDst 'Invoke-DailyPatchCheck.ps1') -Register -RunTime 09:00 -IncludeMicrosoftUpdate
}

# 4. First baselines
if (-not $SkipBaselines) {
    Write-Host 'Creating first baselines (a few minutes)...'
    & (Join-Path $scriptsDst 'Watch-PMMCriticalFolders.ps1') -Baseline
    & (Join-Path $scriptsDst 'Watch-PMMPersistence.ps1') -Baseline
    & (Join-Path $scriptsDst 'Get-PMMInventory.ps1') -NoAlerts
    & (Join-Path $scriptsDst 'Test-PMMHardening.ps1') -NoAlerts
}
Write-Host "Check the whole solution any time with: $scriptsDst\Test-PMMHealth.ps1" -ForegroundColor Cyan
Write-Host "Done. Reports: $root\Reports   Run history: $root\Logs\RunHistory.csv" -ForegroundColor Green
