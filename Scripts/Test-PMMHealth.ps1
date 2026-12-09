#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Protect My Machine - end-to-end health check. Confirms that the whole solution is installed,
    scheduled, running, logging and actually detecting, and tells you exactly what to fix.

.DESCRIPTION
    Read-only by default (it changes no settings). It checks, in order:
      1. Platform        PowerShell version, execution policy, pending reboot
      2. Deployment      every script present, current version, no syntax errors, settings.json valid,
                         deployed copy identical to the package you run it from
      3. Protection      the install folder is read-only for standard users (scripts run elevated)
      4. Schedules       the 10 PMM jobs + 'Daily Patch Check': present, enabled, last result, ran on time
      5. Run history     the latest run of every component succeeded (RunHistory.csv, event 4101)
      6. Baselines       file-integrity, persistence, hardening, inventory and behaviour baselines exist
      7. Telemetry       Sysmon running with the PMM configuration, audit policy, PowerShell logging,
                         event log sizes (and whether a GPO/Intune policy holds them)
      8. Live tests      (skip with -Quick) generates harmless test activity and confirms it is recorded:
                         event log write, process creation (4688 + Sysmon 1), PowerShell script block
                         logging (4104), and PMM tamper detection (Sysmon 11 + 26 on the Config folder)
      9. Dependencies    Windows Update Agent, winget, Microsoft Defender, off-box export target

    Results: console (PASS / WARN / FAIL / INFO), Reports\HealthCheck_<date>.html and .csv, one row in
    Logs\RunHistory.csv (component 'HealthCheck') and an event 4101. A High alert is raised when
    anything FAILS (unless -NoAlerts).

    Exit code: 0 = healthy, 1 = warnings only, 2 = at least one failure
    (so it can also be used as an Intune Remediations detection script).

.PARAMETER Quick
    Skip the live tests (section 8).
.PARAMETER RunJobs
    Also start the unattended PMM jobs now (Inventory, Hardening, Persistence, FileIntegrity, Behavior,
    Recovery, OffBoxExport), wait for each one and confirm it logged a successful run. AppUpdates,
    LogAnalysis and Daily Patch Check are not started (they prompt you or would repeat alerts).
.PARAMETER TestAlert
    Send a test alert through every channel (pop-up + Teams webhook if configured) and ask you to confirm.
.PARAMETER SourcePath
    Folder holding the package scripts to compare with the deployed copy. Default: the folder this script
    runs from, when that is not the deployed Scripts folder.
.PARAMETER NoAlerts
    Do not raise an alert when checks fail.

.EXAMPLE
    .\Test-PMMHealth.ps1                 # full check (about 1 minute)
.EXAMPLE
    .\Test-PMMHealth.ps1 -Quick          # configuration only, no test activity
.EXAMPLE
    .\Test-PMMHealth.ps1 -RunJobs -TestAlert   # end-to-end: run the jobs now and test the alert path
#>
[CmdletBinding()]
param(
    [switch]$Quick,
    [switch]$RunJobs,
    [switch]$TestAlert,
    [string]$SourcePath,
    [switch]$NoAlerts
)

$ErrorActionPreference = 'Stop'
$HealthVersion = '1.3 (2026-12-02)'
$Root       = Join-Path $env:ProgramData 'ProtectMyMachine'
$ScriptsDir = Join-Path $Root 'Scripts'
$ConfigDir  = Join-Path $Root 'Config'
$LogsDir    = Join-Path $Root 'Logs'
$ReportsDir = Join-Path $Root 'Reports'
$BaseDir    = Join-Path $Root 'Baselines'
$TaskPath   = '\ProtectMyMachine\'
$Results    = New-Object System.Collections.Generic.List[object]
$Started    = Get-Date

# ------------------------------------------------------------------ helpers
function Add-Check {
    param([string]$Area, [string]$Check,
          [ValidateSet('PASS','WARN','FAIL','INFO','SKIP')][string]$Status,
          [string]$Detail = '', [string]$Fix = '')
    $Results.Add([pscustomobject]@{ Area = $Area; Check = $Check; Status = $Status; Detail = $Detail; Fix = $Fix })
    $color = @{ PASS = 'Green'; WARN = 'Yellow'; FAIL = 'Red'; INFO = 'Gray'; SKIP = 'DarkGray' }[$Status]
    Write-Host ("  [{0}] {1,-44} {2}" -f $Status, $Check, $Detail) -ForegroundColor $color
    if ($Fix -and $Status -in 'WARN','FAIL') { Write-Host ("         Fix: {0}" -f $Fix) -ForegroundColor DarkYellow }
}

function Invoke-Section {
    param([string]$Name, [scriptblock]$Body)
    Write-Host "`n== $Name ==" -ForegroundColor Cyan
    try { & $Body }
    catch {
        $msg = $_.Exception.Message
        if ([string]::IsNullOrWhiteSpace($msg)) { $msg = ($_ | Out-String).Trim() }
        Add-Check $Name 'Section completed' 'FAIL' "The check itself stopped: $msg" 'Send this output to support; the remaining sections still ran.'
    }
}

function Get-Age([datetime]$Time) {
    $span = (Get-Date) - $Time
    if ($span.TotalHours -lt 1) { return '{0:N0} min ago' -f $span.TotalMinutes }
    if ($span.TotalHours -lt 48) { return '{0:N1} h ago' -f $span.TotalHours }
    '{0:N0} days ago' -f $span.TotalDays
}

function Get-Events {
    param([string]$LogName, [int[]]$Id, [datetime]$Since, [string]$Provider, [int]$Max = 5000)
    $f = @{ LogName = $LogName; StartTime = $Since }
    if ($Id) { $f.Id = $Id }
    if ($Provider) { $f.ProviderName = $Provider }
    try { @(Get-WinEvent -FilterHashtable $f -MaxEvents $Max -ErrorAction Stop) } catch { @() }
}

function Get-EventField {
    param($Event, [string]$Name)
    try {
        $x = [xml]$Event.ToXml()
        ($x.Event.EventData.Data | Where-Object { $_.Name -eq $Name } | Select-Object -First 1).'#text'
    } catch { $null }
}

function Wait-ForEvent {
    <# Polls a log until an event matching the filter appears (events can take a few seconds). #>
    param([string]$LogName, [int[]]$Id, [datetime]$Since, [scriptblock]$Match, [int]$TimeoutSec = 25)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    do {
        $hit = Get-Events -LogName $LogName -Id $Id -Since $Since -Max 2000 | Where-Object $Match | Select-Object -First 1
        if ($hit) { return $hit }
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
    $null
}

function Get-TaskState {
    <# Task state that survives a transient 'Call cancelled' (0x80041032) from the Task Scheduler WMI provider. #>
    param([string]$Path, [string]$Name)
    for ($i = 0; $i -lt 3; $i++) {
        try { return [string](Get-ScheduledTask -TaskPath $Path -TaskName $Name -ErrorAction Stop).State } catch { Start-Sleep -Seconds 5 }
    }
    'Unknown'
}

function Invoke-Quiet {
    <# Runs an external program without PowerShell 5.1 turning its error stream into a terminating error. #>
    param([string]$FilePath, [string[]]$ArgumentList = @())
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 0
    $lines = & $FilePath @ArgumentList 2>&1 | ForEach-Object { ("$_" -replace "`0", '').Trim() } |
        Where-Object { $_ -and $_ -ne 'System.Management.Automation.RemoteException' }
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = @($lines) }
}

# ------------------------------------------------------------------ expected state
$Jobs = @(
    [pscustomobject]@{ Task = 'Inventory';     Script = 'Get-PMMInventory.ps1';           Component = 'Inventory';   MaxAgeH = 26;  Safe = $true }
    [pscustomobject]@{ Task = 'Hardening';     Script = 'Test-PMMHardening.ps1';          Component = 'Hardening';   MaxAgeH = 26;  Safe = $true }
    [pscustomobject]@{ Task = 'Persistence';   Script = 'Watch-PMMPersistence.ps1';       Component = 'Persistence'; MaxAgeH = 26;  Safe = $true }
    [pscustomobject]@{ Task = 'FileIntegrity'; Script = 'Watch-PMMCriticalFolders.ps1';   Component = 'FIM';         MaxAgeH = 5;   Safe = $true }
    [pscustomobject]@{ Task = 'LogAnalysis';   Script = 'Invoke-PMMLogAnalysis.ps1';      Component = 'LogAnalysis'; MaxAgeH = 26;  Safe = $false }
    [pscustomobject]@{ Task = 'Behavior';      Script = 'Invoke-PMMBehaviorAnalysis.ps1'; Component = 'Behavior';    MaxAgeH = 26;  Safe = $true }
    [pscustomobject]@{ Task = 'AppUpdates';    Script = 'Update-PMMApplications.ps1';     Component = 'Apps';        MaxAgeH = 194; Safe = $false }
    [pscustomobject]@{ Task = 'Recovery';      Script = 'Test-PMMRecoveryReadiness.ps1';  Component = 'Recover';     MaxAgeH = 194; Safe = $true }
    [pscustomobject]@{ Task = 'OffBoxExport';  Script = 'Test-PMMRecoveryReadiness.ps1';  Component = 'Recover';     MaxAgeH = 26;  Safe = $true }
    [pscustomobject]@{ Task = 'HealthCheck';   Script = 'Test-PMMHealth.ps1';             Component = 'HealthCheck'; MaxAgeH = 26;  Safe = $false }
)
$RequiredFiles = @('PMM.Common.psm1') + @($Jobs | Where-Object Task -ne 'HealthCheck' | Select-Object -ExpandProperty Script -Unique)
$OptionalFiles = @('Install-PMMLogging.ps1','Invoke-DailyPatchCheck.ps1','Invoke-PMMIncidentResponse.ps1',
                   'Register-PMMTasks.ps1','Test-PMMSysmonConfig.ps1','Test-PMMHealth.ps1')

# Version markers: a string that only exists in the current release of each file.
$VersionMarkers = @(
    @{ File = 'PMM.Common.psm1';        Marker = 'function Invoke-PmmNative'; Fix = 'module older than 25-Nov (empty NativeCommandError fix)' }
    @{ File = 'PMM.Common.psm1';        Marker = 'function Get-PmmErrorText'; Fix = 'module older than 25-Nov (empty error text fix)' }
    @{ File = 'PMM.Common.psm1';        Marker = "'InvalidPath'";             Fix = 'module older than 26-Nov (illegal characters in path fix)' }
    @{ File = 'Get-PMMInventory.ps1';   Marker = 'SoftLanding';               Fix = 'inventory older than 26-Nov (SoftLanding false positives)' }
    @{ File = 'Test-PMMHardening.ps1';  Marker = 'Private="R"';              Fix = 'hardening check older than 26-Nov (firewall IDs, admin and lock checks)' }
    @{ File = 'PMM.Common.psm1';        Marker = 'EventLogReader';            Fix = 'module older than 2-Dec (fast event reader)' }
    @{ File = 'PMM.Common.psm1';        Marker = 'function Get-PmmFileName';  Fix = 'module older than 2-Dec (illegal characters in path in log/behaviour analysis)' }
    @{ File = 'Install-PMMLogging.ps1'; Marker = 'Install-SysmonTwoStage';    Fix = 'logging installer older than 25-Nov (two-stage Sysmon install)' }
)

$AuditSubcategories = [ordered]@{
    'Credential Validation' = 'SF'; 'Logon' = 'SF'; 'Logoff' = 'S'; 'Account Lockout' = 'SF'; 'Special Logon' = 'S'
    'Other Logon/Logoff Events' = 'SF'; 'Group Membership' = 'S'; 'User Account Management' = 'SF'
    'Security Group Management' = 'SF'; 'Other Account Management Events' = 'SF'; 'Process Creation' = 'S'
    'Plug and Play Events' = 'S'; 'File System' = 'SF'; 'Other Object Access Events' = 'SF'; 'Removable Storage' = 'SF'
    'File Share' = 'SF'; 'Detailed File Share' = 'F'; 'Audit Policy Change' = 'SF'; 'Authentication Policy Change' = 'S'
    'MPSSVC Rule-Level Policy Change' = 'SF'; 'Sensitive Privilege Use' = 'SF'; 'Security State Change' = 'SF'
    'Security System Extension' = 'SF'; 'System Integrity' = 'SF'; 'Other System Events' = 'SF'
}
$EventLogSizes = [ordered]@{
    'Security' = 1024; 'System' = 256; 'Application' = 256; 'Microsoft-Windows-Sysmon/Operational' = 1024
    'Microsoft-Windows-PowerShell/Operational' = 512; 'Windows PowerShell' = 256
    'Microsoft-Windows-Windows Defender/Operational' = 128; 'Microsoft-Windows-TaskScheduler/Operational' = 128
}
$RegChecks = @(
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'SCENoApplyLegacyAuditPolicy'; Value = 1; Label = 'Advanced audit policy enforced' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Value = 1; Label = 'Command line in event 4688' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Value = 1; Label = 'PowerShell script block logging' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'; Name = 'EnableModuleLogging'; Value = 1; Label = 'PowerShell module logging' }
)

Write-Host "Protect My Machine - health check $HealthVersion on $env:COMPUTERNAME ($(Get-Date -Format 'yyyy-MM-dd HH:mm'))" -ForegroundColor Cyan

# ------------------------------------------------------------------ module (for logging and alerts)
$ModuleOk = $false
$modulePath = Join-Path $ScriptsDir 'PMM.Common.psm1'
if (-not (Test-Path $modulePath)) { $modulePath = Join-Path $PSScriptRoot 'PMM.Common.psm1' }
try {
    Import-Module $modulePath -Force -DisableNameChecking
    $ModuleOk = [bool](Get-Command Start-PmmRun -ErrorAction SilentlyContinue)
} catch { }
$run = $null
if ($ModuleOk) { try { $run = Start-PmmRun -Component 'HealthCheck' } catch { } }
$Settings = $null
if ($ModuleOk) { try { $Settings = Get-PmmSettings } catch { } }

# ================================================================== 1. Platform
Invoke-Section 'Platform' {
    $v = $PSVersionTable.PSVersion
    Add-Check 'Platform' 'PowerShell version' $(if ($v.Major -ge 5) { 'PASS' } else { 'FAIL' }) "$v"
    $os = Get-CimInstance Win32_OperatingSystem
    Add-Check 'Platform' 'Operating system' 'INFO' "$($os.Caption) build $($os.BuildNumber), last boot $(Get-Age $os.LastBootUpTime)"
    $pol = Get-ExecutionPolicy -List | Where-Object { $_.ExecutionPolicy -ne 'Undefined' } |
           ForEach-Object { "$($_.Scope)=$($_.ExecutionPolicy)" }
    Add-Check 'Platform' 'Execution policy' 'INFO' (($pol -join ', ') + ' (tasks run with -ExecutionPolicy Bypass)')
    $reboot = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reboot += 'Windows Update' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reboot += 'Component servicing' }
    if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations) { $reboot += 'File rename' }
    if ($reboot) { Add-Check 'Platform' 'Pending reboot' 'WARN' ($reboot -join ', ') 'Restart the machine so installed patches take effect.' }
    else { Add-Check 'Platform' 'Pending reboot' 'PASS' 'None' }
}

# ================================================================== 2. Deployment
Invoke-Section 'Deployment' {
    foreach ($d in $Root, $ScriptsDir, $ConfigDir, $LogsDir, $ReportsDir, $BaseDir) {
        if (-not (Test-Path $d)) { Add-Check 'Deployment' "Folder $(Split-Path $d -Leaf)" 'FAIL' "$d missing" 'Run Register-PMMTasks.ps1 from the package folder.' }
    }
    if (-not (Test-Path $ScriptsDir)) { return }

    $missing = @($RequiredFiles | Where-Object { -not (Test-Path (Join-Path $ScriptsDir $_)) })
    if ($missing) { Add-Check 'Deployment' 'Required scripts' 'FAIL' ("Missing: " + ($missing -join ', ')) 'Run Register-PMMTasks.ps1 from the latest package.' }
    else { Add-Check 'Deployment' 'Required scripts' 'PASS' "$($RequiredFiles.Count) of $($RequiredFiles.Count) present" }
    $optMissing = @($OptionalFiles | Where-Object { -not (Test-Path (Join-Path $ScriptsDir $_)) })
    if ($optMissing) { Add-Check 'Deployment' 'Supporting scripts' 'WARN' ("Missing: " + ($optMissing -join ', ')) 'Copy them from the package (they are run by hand).' }
    else { Add-Check 'Deployment' 'Supporting scripts' 'PASS' "$($OptionalFiles.Count) of $($OptionalFiles.Count) present" }

    # Syntax: every deployed script must parse
    $bad = @()
    foreach ($f in Get-ChildItem $ScriptsDir -File | Where-Object { $_.Extension -in '.ps1','.psm1' }) {
        $tokens = $null; $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errs)
        if ($errs.Count) { $bad += "$($f.Name) (line $($errs[0].Extent.StartLineNumber): $($errs[0].Message))" }
    }
    if ($bad) { Add-Check 'Deployment' 'Script syntax' 'FAIL' ($bad -join '; ') 'Re-copy the file from the package; it is damaged or was edited.' }
    else { Add-Check 'Deployment' 'Script syntax' 'PASS' 'All deployed scripts parse cleanly' }

    # Current version markers
    $old = @()
    foreach ($m in $VersionMarkers) {
        $p = Join-Path $ScriptsDir $m.File
        if ((Test-Path $p) -and -not (Select-String -Path $p -SimpleMatch $m.Marker -Quiet)) { $old += "$($m.File): $($m.Fix)" }
    }
    if ($old) { Add-Check 'Deployment' 'Script versions' 'FAIL' ($old -join '; ') 'Extract the latest ProtectMyMachine.zip and run Register-PMMTasks.ps1 again.' }
    else { Add-Check 'Deployment' 'Script versions' 'PASS' 'All fixes up to 26-Nov are deployed' }

    # Deployed copy vs package
    $src = $SourcePath
    if (-not $src -and ((Resolve-Path $PSScriptRoot).Path.TrimEnd('\') -ne (Resolve-Path $ScriptsDir).Path.TrimEnd('\'))) { $src = $PSScriptRoot }
    if ($src -and (Test-Path $src)) {
        $diff = @()
        foreach ($f in Get-ChildItem $src -File | Where-Object { $_.Extension -in '.ps1','.psm1' }) {
            $dst = Join-Path $ScriptsDir $f.Name
            if (-not (Test-Path $dst)) { $diff += "$($f.Name) (not deployed)"; continue }
            if ((Get-FileHash $f.FullName).Hash -ne (Get-FileHash $dst).Hash) { $diff += $f.Name }
        }
        if ($diff) { Add-Check 'Deployment' 'Deployed copy matches package' 'WARN' ("Different: " + ($diff -join ', ')) "Run $src\Register-PMMTasks.ps1 to deploy the package version." }
        else { Add-Check 'Deployment' 'Deployed copy matches package' 'PASS' "Identical to $src" }
    } else { Add-Check 'Deployment' 'Deployed copy matches package' 'SKIP' 'Run from the package folder (or use -SourcePath) to compare' }

    # Settings
    $sf = Join-Path $ConfigDir 'settings.json'
    if (-not (Test-Path $sf)) { Add-Check 'Deployment' 'settings.json' 'WARN' 'Missing - defaults are used' 'Copy Config\settings.json from the package.' }
    else {
        try {
            $s = Get-Content $sf -Raw | ConvertFrom-Json
            Add-Check 'Deployment' 'settings.json' 'PASS' 'Valid JSON'
            if ($s.MinAlertSeverity -and $s.MinAlertSeverity -notin 'Info','Medium','High','Critical') {
                Add-Check 'Deployment' 'MinAlertSeverity' 'FAIL' "'$($s.MinAlertSeverity)' is not Info, Medium, High or Critical" 'Fix the value in settings.json.'
            }
            if ([string]::IsNullOrWhiteSpace($s.TeamsWebhookUrl)) { Add-Check 'Deployment' 'Teams alert channel' 'INFO' 'Not configured - alerts are pop-ups and event log only' }
            elseif ($s.TeamsWebhookUrl -notmatch '^https://') { Add-Check 'Deployment' 'Teams alert channel' 'FAIL' 'TeamsWebhookUrl is not an https URL' 'Paste the Workflows webhook URL into settings.json.' }
            else { Add-Check 'Deployment' 'Teams alert channel' 'PASS' 'Webhook configured (use -TestAlert to prove it)' }
        } catch { Add-Check 'Deployment' 'settings.json' 'FAIL' "Invalid JSON: $($_.Exception.Message)" 'Fix the file (check commas and backslashes, which must be doubled).' }
    }
    if (Test-Path (Join-Path $ConfigDir 'sysmonconfig-pmm.xml')) { Add-Check 'Deployment' 'Sysmon configuration file' 'PASS' 'Present in Config' }
    else { Add-Check 'Deployment' 'Sysmon configuration file' 'WARN' 'Missing from Config' 'Run Install-PMMLogging.ps1 from the package folder.' }

    # Code signing (informational unless AllSigned is enforced)
    $files = @(Get-ChildItem $ScriptsDir -File | Where-Object { $_.Extension -in '.ps1','.psm1' })
    $signed = @($files | Where-Object { (Get-AuthenticodeSignature $_.FullName).Status -eq 'Valid' }).Count
    $eff = Get-ExecutionPolicy
    if ($signed -lt $files.Count -and $eff -eq 'AllSigned') { Add-Check 'Deployment' 'Script signatures' 'FAIL' "$signed of $($files.Count) signed while policy is AllSigned" 'Run Register-PMMTasks.ps1 -CertificateThumbprint <thumbprint>.' }
    else { Add-Check 'Deployment' 'Script signatures' 'INFO' "$signed of $($files.Count) signed" }
}

# ================================================================== 3. Folder protection
Invoke-Section 'Folder protection' {
    $broadSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4')    # Everyone, Authenticated Users, Users, Interactive
    $writeMask = [int64]1343029590   # write/append data, attributes, delete, change permissions, take ownership, generic write/all
    foreach ($d in $Root, $ScriptsDir, $ConfigDir) {
        if (-not (Test-Path $d)) { continue }
        $acl = Get-Acl $d
        $weak = @()
        foreach ($ace in $acl.Access) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            $sid = $null
            try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = "$($ace.IdentityReference)" }
            $isBroad = ($sid -in $broadSids) -or ($sid -match '^S-1-5-21-.+-513$')    # Domain Users
            if ($isBroad -and ((([int64][int]$ace.FileSystemRights) -band $writeMask) -ne 0)) { $weak += "$($ace.IdentityReference): $($ace.FileSystemRights)" }
        }
        $name = if ($d -eq $Root) { 'ProtectMyMachine' } else { Split-Path $d -Leaf }
        if ($weak) { Add-Check 'Protection' "$name folder write access" 'FAIL' ("Standard users can modify: " + ($weak -join '; ')) 'Run Register-PMMTasks.ps1 again (it re-applies the lock-down).' }
        else { Add-Check 'Protection' "$name folder write access" 'PASS' 'Only SYSTEM and Administrators can change files' }
    }
    if (Test-Path $Root) {
        if ((Get-Acl $Root).AreAccessRulesProtected) { Add-Check 'Protection' 'Inheritance from ProgramData' 'PASS' 'Disabled (folder has its own permissions)' }
        else { Add-Check 'Protection' 'Inheritance from ProgramData' 'WARN' 'Still inherits ProgramData permissions (users can create files)' 'Run Register-PMMTasks.ps1 again.' }
    }
}

# ================================================================== 4. Scheduled tasks
Invoke-Section 'Scheduled jobs' {
    $resultText = @{ '0' = 'Success'; '267009' = 'Running now'; '267011' = 'Never run'; '267014' = 'Stopped by user'; '267010' = 'Disabled'; '2147750687' = 'Already running'; '2147942402' = 'File not found'; '1' = 'Script error (exit 1)' }
    foreach ($j in $Jobs) {
        $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $j.Task -ErrorAction SilentlyContinue
        $label = "Job $($j.Task)"
        if (-not $t) {
            if ($j.Task -eq 'HealthCheck') { Add-Check 'Schedules' $label 'WARN' 'Not scheduled' 'Run the latest Register-PMMTasks.ps1 (it adds a daily health check).' }
            else { Add-Check 'Schedules' $label 'FAIL' 'Not registered' 'Run Register-PMMTasks.ps1.' }
            continue
        }
        if ($t.State -eq 'Disabled') { Add-Check 'Schedules' $label 'FAIL' 'Disabled' "Enable-ScheduledTask -TaskPath '$TaskPath' -TaskName '$($j.Task)'"; continue }
        $taskArgs = ($t.Actions | Select-Object -First 1).Arguments
        $scriptPath = Join-Path $ScriptsDir $j.Script
        if ($taskArgs -notmatch [regex]::Escape($scriptPath)) { Add-Check 'Schedules' $label 'FAIL' "Action does not point to $scriptPath" 'Run Register-PMMTasks.ps1.'; continue }
        $info = Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $j.Task
        $code = [int64]$info.LastTaskResult
        if ($code -lt 0) { $code += 4294967296 }
        $codeText = if ($resultText.ContainsKey("$code")) { $resultText["$code"] } else { '0x{0:X8}' -f $code }
        $okCodes = @(0, 267009, 2147750687)
        if ($j.Task -eq 'HealthCheck') { $okCodes += 1, 2; if ($code -in 1, 2) { $codeText = "completed, exit $code (warnings/failures found)" } }
        $neverRan = (-not $info.LastRunTime) -or ($info.LastRunTime.Year -lt 2000)
        $runAs = "$($t.Principal.UserId)$(if ($t.Principal.LogonType -eq 'Interactive') { ' (only when logged on)' })"
        $next = if ($info.NextRunTime) { "next $(Get-Date $info.NextRunTime -Format 'ddd HH:mm')" } else { 'NO NEXT RUN' }
        if ($neverRan) { Add-Check 'Schedules' $label 'WARN' "Never run yet; $next; runs as $runAs" "Start-ScheduledTask -TaskPath '$TaskPath' -TaskName '$($j.Task)'"; continue }
        $ageH = ((Get-Date) - $info.LastRunTime).TotalHours
        $detail = "Last run $(Get-Age $info.LastRunTime): $codeText; $next"
        if ($code -notin $okCodes) { Add-Check 'Schedules' $label 'FAIL' $detail "See Logs\$($j.Component)_*.log and the run-history section below." }
        elseif ($ageH -gt $j.MaxAgeH) { Add-Check 'Schedules' $label 'WARN' "$detail (expected every $([math]::Min($j.MaxAgeH, 168)) h or less)" 'Missed runs: the PC was off or you were logged off. Run -DetectionAsSystem to cover logged-off periods.' }
        elseif (-not $info.NextRunTime) { Add-Check 'Schedules' $label 'WARN' $detail 'The task has no future trigger; run Register-PMMTasks.ps1.' }
        else { Add-Check 'Schedules' $label 'PASS' $detail }
    }

    # Daily Patch Check (own task in the root folder)
    $pt = Get-ScheduledTask -TaskName 'Daily Patch Check' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $pt) { Add-Check 'Schedules' 'Job Daily Patch Check' 'FAIL' 'Not registered' 'Run Invoke-DailyPatchCheck.ps1 -Register -RunTime 09:00 -IncludeMicrosoftUpdate' }
    elseif ($pt.State -eq 'Disabled') { Add-Check 'Schedules' 'Job Daily Patch Check' 'FAIL' 'Disabled' "Enable-ScheduledTask -TaskName 'Daily Patch Check'" }
    else {
        $pi = $pt | Get-ScheduledTaskInfo
        $code = [int64]$pi.LastTaskResult; if ($code -lt 0) { $code += 4294967296 }
        if ((-not $pi.LastRunTime) -or $pi.LastRunTime.Year -lt 2000) { Add-Check 'Schedules' 'Job Daily Patch Check' 'WARN' 'Never run yet' "Start-ScheduledTask -TaskName 'Daily Patch Check'" }
        elseif ($code -notin 0, 267009) { Add-Check 'Schedules' 'Job Daily Patch Check' 'FAIL' ("Last run $(Get-Age $pi.LastRunTime): 0x{0:X8}" -f $code) 'See C:\ProgramData\PatchCheck\PatchCheck_<month>.log' }
        elseif (((Get-Date) - $pi.LastRunTime).TotalHours -gt 26) { Add-Check 'Schedules' 'Job Daily Patch Check' 'WARN' "Last run $(Get-Age $pi.LastRunTime)" 'It runs only while you are logged on; check the PC was on at 09:00.' }
        else { Add-Check 'Schedules' 'Job Daily Patch Check' 'PASS' "Last run $(Get-Age $pi.LastRunTime): Success" }
    }
    $rem = Get-ScheduledTask -TaskName 'Daily Patch Check - Critical Reminder' -ErrorAction SilentlyContinue
    if ($rem) { Add-Check 'Schedules' 'Critical patch reminder' 'WARN' 'A postponed CRITICAL patch reminder is pending' 'Install the critical updates when the reminder appears.' }
    $hist = Join-Path $env:ProgramData 'PatchCheck\PatchRunHistory.csv'
    if (Test-Path $hist) {
        $last = Import-Csv $hist | Select-Object -Last 1
        $txt = (($last.PSObject.Properties | Where-Object { $_.Name -match 'Start|Pending|Critical|Decision|Outcome|Installed|Result' } |
                 ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', ')
        Add-Check 'Schedules' 'Last patch check' 'INFO' $txt
    } else { Add-Check 'Schedules' 'Last patch check' 'WARN' 'PatchRunHistory.csv not found - the patch check has never completed' "Start-ScheduledTask -TaskName 'Daily Patch Check'" }
}

# ================================================================== 5. Run history
Invoke-Section 'Run history' {
    $rh = Join-Path $LogsDir 'RunHistory.csv'
    if (-not (Test-Path $rh)) { Add-Check 'Run history' 'RunHistory.csv' 'FAIL' 'Not found - no job has completed' 'Start one job by hand, e.g. Start-ScheduledTask -TaskPath \ProtectMyMachine\ -TaskName Hardening'; return }
    $rows = @(Import-Csv $rh)
    Add-Check 'Run history' 'RunHistory.csv' 'PASS' "$($rows.Count) runs recorded"
    $parse = { param($s) try { [datetime]::ParseExact($s, 'yyyy-MM-dd HH:mm:ss', $null) } catch { [datetime]::MinValue } }
    $weekAgo = (Get-Date).AddDays(-7)
    foreach ($comp in 'Logging','Inventory','Hardening','Persistence','FIM','LogAnalysis','Behavior','Apps','Recover') {
        $mine = @($rows | Where-Object Component -eq $comp)
        if (-not $mine) {
            $st = if ($comp -in 'Apps','Recover') { 'WARN' } else { 'FAIL' }
            Add-Check 'Run history' "Component $comp" $st 'No run recorded yet' 'Wait for its schedule or start its task by hand.'
            continue
        }
        $last = $mine[-1]
        $when = & $parse $last.StartTime
        $errs7 = @($mine | Where-Object { $_.Outcome -eq 'Error' -and (& $parse $_.StartTime) -gt $weekAgo }).Count
        $detail = "Last $(Get-Age $when): $($last.Outcome), findings $($last.Findings) (C$($last.Critical)/H$($last.High)/M$($last.Medium))"
        if ($last.Outcome -eq 'Error') {
            $e = "$($last.Error)"; if ($e.Length -gt 220) { $e = $e.Substring(0, 220) + '...' }
            Add-Check 'Run history' "Component $comp" 'FAIL' "$detail - $e" "Get-Content $LogsDir\$($comp)_$(Get-Date -Format yyyyMM).log -Tail 30"
        } elseif ($last.Outcome -eq 'CompletedWithErrors') {
            Add-Check 'Run history' "Component $comp" 'WARN' $detail 'Open the latest report for the failed items.'
        } elseif ($errs7) {
            Add-Check 'Run history' "Component $comp" 'PASS' "$detail ($errs7 earlier error(s) this week, now recovered)"
        } else { Add-Check 'Run history' "Component $comp" 'PASS' $detail }
    }
    $summaries = Get-Events -LogName Application -Provider 'ProtectMyMachine' -Id 4101 -Since (Get-Date).AddHours(-26)
    if ($summaries) { Add-Check 'Run history' 'Run summaries in event log (4101)' 'PASS' "$($summaries.Count) in the last 26 h" }
    else { Add-Check 'Run history' 'Run summaries in event log (4101)' 'WARN' 'None in the last 26 h' 'Jobs have not run, or the ProtectMyMachine event source is missing.' }
    $alerts = Get-Events -LogName Application -Provider 'ProtectMyMachine' -Id 4201, 4202 -Since $weekAgo
    $crit = @($alerts | Where-Object Id -eq 4202).Count
    if ($crit) { Add-Check 'Run history' 'Alerts last 7 days' 'WARN' "$crit Critical, $($alerts.Count - $crit) High" 'Review them: Get-WinEvent -FilterHashtable @{LogName=''Application''; ProviderName=''ProtectMyMachine''; Id=4202}' }
    else { Add-Check 'Run history' 'Alerts last 7 days' 'INFO' "0 Critical, $($alerts.Count) High" }
}

# ================================================================== 6. Baselines
Invoke-Section 'Baselines' {
    $checks = @(
        @{ Name = 'File integrity baseline'; Path = 'FIM\baseline.json';         Count = 'Files';   Fix = 'Watch-PMMCriticalFolders.ps1 -Baseline' }
        @{ Name = 'Persistence baseline';    Path = 'Persistence\baseline.json'; Count = 'Entries'; Fix = 'Watch-PMMPersistence.ps1 -Baseline' }
    )
    foreach ($c in $checks) {
        $p = Join-Path $BaseDir $c.Path
        if (-not (Test-Path $p)) { Add-Check 'Baselines' $c.Name 'FAIL' 'Missing - changes cannot be detected' "Run $ScriptsDir\$($c.Fix)"; continue }
        try {
            $j = Get-Content $p -Raw | ConvertFrom-Json
            $n = @($j.($c.Count)).Count
            if ($n -eq 0) { Add-Check 'Baselines' $c.Name 'FAIL' 'Baseline is empty' "Run $ScriptsDir\$($c.Fix)" }
            else { Add-Check 'Baselines' $c.Name 'PASS' "$n items, created $($j.Created) by $($j.By)" }
        } catch { Add-Check 'Baselines' $c.Name 'FAIL' "Unreadable: $($_.Exception.Message)" "Run $ScriptsDir\$($c.Fix)" }
    }
    $hp = Join-Path $BaseDir 'Hardening\last.json'
    if (Test-Path $hp) {
        $h = Get-Content $hp -Raw | ConvertFrom-Json
        $failed = @($h.Results | Where-Object { $_.Status -eq 'Fail' -or $_.Result -eq 'Fail' }).Count
        $st = if ([int]$h.Score -ge 80) { 'PASS' } else { 'WARN' }
        Add-Check 'Baselines' 'Hardening score' $st "Score $($h.Score)/100 on $($h.Timestamp)$(if ($failed) { ", $failed failed checks" })" 'Open the latest Reports\Hardening_*.html; most gaps need Intune/GPO (Tamper Protection, ASR, LLMNR).'
    } else { Add-Check 'Baselines' 'Hardening score' 'WARN' 'No hardening result yet' "Start-ScheduledTask -TaskPath '$TaskPath' -TaskName Hardening" }
    $inv = @(Get-ChildItem (Join-Path $BaseDir 'Inventory') -Filter 'inventory_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime)
    if ($inv) { Add-Check 'Baselines' 'Inventory snapshots' 'PASS' "$($inv.Count) snapshots, latest $(Get-Age $inv[-1].LastWriteTime)" }
    else { Add-Check 'Baselines' 'Inventory snapshots' 'FAIL' 'None' "Run $ScriptsDir\Get-PMMInventory.ps1" }
    $bp = Join-Path $BaseDir 'Behavior\profile.json'
    if (Test-Path $bp) {
        $b = Get-Content $bp -Raw | ConvertFrom-Json
        $need = 14; if ($Settings -and $Settings.BehaviorLearningDays) { $need = [int]$Settings.BehaviorLearningDays }
        $have = @($b.Days).Count
        if ($have -lt $need) { Add-Check 'Baselines' 'Behaviour profile' 'INFO' "Learning: $have of $need days (no behaviour alerts until then)" }
        else { Add-Check 'Baselines' 'Behaviour profile' 'PASS' "$have days learned - detecting" }
    } else { Add-Check 'Baselines' 'Behaviour profile' 'WARN' 'Not started' "Start-ScheduledTask -TaskPath '$TaskPath' -TaskName Behavior" }
}

# ================================================================== 7. Telemetry
Invoke-Section 'Telemetry' {
    $svc = Get-CimInstance Win32_Service -Filter "Name='Sysmon64' OR Name='Sysmon'" | Select-Object -First 1
    if (-not $svc) { Add-Check 'Telemetry' 'Sysmon service' 'FAIL' 'Not installed' 'Run Install-PMMLogging.ps1 from the package folder.' }
    else {
        $exe = $svc.PathName.Trim('"')
        $sig = Get-AuthenticodeSignature $exe
        $ver = (Get-Item $exe).VersionInfo.FileVersion
        $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject -replace '^CN=([^,]+).*$', '$1' } else { 'none' }
        $st = if ($svc.State -eq 'Running' -and $svc.StartMode -eq 'Auto') { 'PASS' } else { 'FAIL' }
        Add-Check 'Telemetry' 'Sysmon service' $st "$($svc.Name) $($svc.State), start $($svc.StartMode), version $ver" 'Start-Service Sysmon64; Set-Service Sysmon64 -StartupType Automatic'
        if ($sig.Status -eq 'Valid' -and $signer -match 'Microsoft') { Add-Check 'Telemetry' 'Sysmon binary signature' 'PASS' "Valid, $signer" }
        else { Add-Check 'Telemetry' 'Sysmon binary signature' 'FAIL' "$($sig.Status), signer $signer" 'Possible tampering: reinstall Sysmon from download.sysinternals.com and investigate.' }
        # The driver is a file-system minifilter: check the driver service and the loaded filter list
        $drvState = (Get-Service -Name SysmonDrv -ErrorAction SilentlyContinue).Status
        $fl = Invoke-Quiet fltmc.exe @('filters')
        $filterLoaded = [bool]($fl.Output | Where-Object { $_ -match '^\s*SysmonDrv\b' })
        if ($drvState -eq 'Running' -or $filterLoaded) { Add-Check 'Telemetry' 'Sysmon driver' 'PASS' "SysmonDrv loaded$(if ($drvState) { " (service $drvState)" })" }
        elseif (-not $drvState -and -not $fl.Output) { Add-Check 'Telemetry' 'Sysmon driver' 'INFO' 'Could not query the driver (the event-flow and live tests below confirm it works)' }
        else { Add-Check 'Telemetry' 'Sysmon driver' 'FAIL' "SysmonDrv not loaded (service: $(if ($drvState) { $drvState } else { 'not found' }))" 'Reinstall Sysmon with Install-PMMLogging.ps1.' }
        $dump = Invoke-Quiet $exe @('-c')
        $text = $dump.Output -join "`n"
        if ($text -match 'ProtectMyMachine') {
            $hash = ([regex]::Match($text, '(?im)^\s*Config(uration)?\s*hash:\s*(.+)$')).Groups[2].Value
            Add-Check 'Telemetry' 'Sysmon configuration' 'PASS' "PMM rules loaded$(if ($hash) { " ($hash)" })"
        } elseif ($dump.ExitCode -ne 0 -and -not $text) {
            Add-Check 'Telemetry' 'Sysmon configuration' 'WARN' "Could not read the configuration (exit $($dump.ExitCode))" 'Run: Sysmon64.exe -c   and look for ProtectMyMachine rules.'
        } else {
            Add-Check 'Telemetry' 'Sysmon configuration' 'FAIL' 'Running with the DEFAULT configuration (no PMM rules)' "Sysmon64.exe -c `"$ConfigDir\sysmonconfig-pmm.xml`""
        }
    }

    # Audit policy
    $ap = Invoke-Quiet auditpol.exe @('/get', '/category:*', '/r')
    $current = @{}
    ($ap.Output | Where-Object { $_ -match ',' } | ConvertFrom-Csv) | ForEach-Object { if ($_.Subcategory) { $current[$_.Subcategory.Trim()] = $_.'Inclusion Setting' } }
    if (-not $current.Count) { Add-Check 'Telemetry' 'Audit policy' 'WARN' 'Could not read the audit policy' 'Run auditpol /get /category:* in an elevated prompt.' }
    else {
        $gaps = @()
        foreach ($sub in $AuditSubcategories.Keys) {
            $want = $AuditSubcategories[$sub]; $cur = "$($current[$sub])"
            if (($want -match 'S' -and $cur -notmatch 'Success') -or ($want -match 'F' -and $cur -notmatch 'Failure')) { $gaps += "$sub ($cur)" }
        }
        if ($gaps) { Add-Check 'Telemetry' 'Audit policy' 'FAIL' ("$($gaps.Count) of $($AuditSubcategories.Count) not as required: " + ($gaps -join '; ')) 'Run Install-PMMLogging.ps1 -SkipSysmon. If it reverts, a GPO/Intune policy overrides it.' }
        else { Add-Check 'Telemetry' 'Audit policy' 'PASS' "$($AuditSubcategories.Count) of $($AuditSubcategories.Count) subcategories as required" }
    }

    foreach ($r in $RegChecks) {
        $v = (Get-ItemProperty -Path $r.Path -Name $r.Name -ErrorAction SilentlyContinue).($r.Name)
        if ([string]$v -eq [string]$r.Value) { Add-Check 'Telemetry' $r.Label 'PASS' 'On' }
        else { Add-Check 'Telemetry' $r.Label 'FAIL' "Value '$v'" 'Run Install-PMMLogging.ps1 -SkipSysmon.' }
    }

    foreach ($ln in $EventLogSizes.Keys) {
        $l = Get-WinEvent -ListLog $ln -ErrorAction SilentlyContinue
        if (-not $l) { Add-Check 'Telemetry' "Log $ln" 'WARN' 'Not present'; continue }
        $mb = [math]::Round($l.MaximumSizeInBytes / 1MB)
        $want = $EventLogSizes[$ln]
        $polKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\$ln"
        $polMax = (Get-ItemProperty $polKey -Name MaxSize -ErrorAction SilentlyContinue).MaxSize
        $polNote = if ($polMax) { " - held at $([math]::Round($polMax / 1024)) MB by GPO/Intune policy" } else { '' }
        if (-not $l.IsEnabled) { Add-Check 'Telemetry' "Log $ln" 'FAIL' 'Disabled' "wevtutil sl `"$ln`" /e:true" }
        elseif ($mb -lt $want) {
            $fix = if ($polMax) { 'A policy sets this size: ask the Intune/GPO owner to raise it.' } else { "wevtutil sl `"$ln`" /ms:$([int64]$want * 1MB)" }
            Add-Check 'Telemetry' "Log $ln" 'WARN' "$mb MB (want $want MB or more)$polNote" $fix
        } else { Add-Check 'Telemetry' "Log $ln" 'PASS' "$mb MB$polNote" }
    }

    $recent = Get-Events -LogName 'Microsoft-Windows-Sysmon/Operational' -Since (Get-Date).AddHours(-1) -Max 50
    if ($recent) { Add-Check 'Telemetry' 'Sysmon events flowing' 'PASS' "$($recent.Count)+ events in the last hour" }
    else { Add-Check 'Telemetry' 'Sysmon events flowing' 'FAIL' 'No Sysmon events in the last hour' 'Check the Sysmon service and its configuration.' }

    foreach ($src in 'ProtectMyMachine', 'DailyPatchCheck') {
        $exists = $false; try { $exists = [System.Diagnostics.EventLog]::SourceExists($src) } catch { }
        if ($exists) { Add-Check 'Telemetry' "Event source $src" 'PASS' 'Registered' }
        else { Add-Check 'Telemetry' "Event source $src" 'WARN' 'Not registered yet (created on the first run)' }
    }
}

# ================================================================== 8. Live tests
Invoke-Section 'Live detection tests' {
    if ($Quick) { Add-Check 'Live tests' 'Live tests' 'SKIP' 'Skipped (-Quick)'; return }
    $marker = 'PMMHealth-' + ([guid]::NewGuid().ToString('N').Substring(0, 8))
    $t0 = (Get-Date).AddSeconds(-5)
    Write-Host "  Generating harmless test activity tagged $marker ..." -ForegroundColor Gray

    # a) Event log write path (used for every run summary and alert)
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists('ProtectMyMachine')) { New-EventLog -LogName Application -Source 'ProtectMyMachine' }
        Write-EventLog -LogName Application -Source 'ProtectMyMachine' -EntryType Information -EventId 4190 -Message "Health check test event $marker"
    } catch { }
    $e = Wait-ForEvent -LogName Application -Id 4190 -Since $t0 -Match { $_.Message -match $marker } -TimeoutSec 10
    if ($e) { Add-Check 'Live tests' 'Event log write' 'PASS' 'Test event 4190 written and read back' }
    else { Add-Check 'Live tests' 'Event log write' 'FAIL' 'Test event not found' 'Check the Application log is enabled and not full.' }

    # b) Process creation: Security 4688 with command line, Sysmon event 1
    Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList "/c echo $marker" -WindowStyle Hidden -Wait
    $e = Wait-ForEvent -LogName Security -Id 4688 -Since $t0 -Match { (Get-EventField $_ 'CommandLine') -match $marker }
    if ($e) { Add-Check 'Live tests' 'Process audit (4688 + command line)' 'PASS' 'Recorded with full command line' }
    else { Add-Check 'Live tests' 'Process audit (4688 + command line)' 'FAIL' 'Test process not recorded' 'Process Creation auditing or command-line capture is off: Install-PMMLogging.ps1 -SkipSysmon' }
    $e = Wait-ForEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 1 -Since $t0 -Match { (Get-EventField $_ 'CommandLine') -match $marker }
    if ($e) { Add-Check 'Live tests' 'Sysmon process events (1)' 'PASS' 'Recorded' }
    else { Add-Check 'Live tests' 'Sysmon process events (1)' 'FAIL' 'Test process not recorded by Sysmon' 'Check the Sysmon service and configuration.' }

    # c) PowerShell script block logging (4104)
    Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList "-NoProfile -NonInteractive -Command `"Write-Output '$marker'`"" -WindowStyle Hidden -Wait
    $e = Wait-ForEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -Id 4104 -Since $t0 -Match { (Get-EventField $_ 'ScriptBlockText') -match $marker }
    if ($e) { Add-Check 'Live tests' 'PowerShell script block logging (4104)' 'PASS' 'Recorded' }
    else { Add-Check 'Live tests' 'PowerShell script block logging (4104)' 'FAIL' 'Test command not recorded' 'Run Install-PMMLogging.ps1 -SkipSysmon (or a policy disables it).' }

    # d) Tamper detection on the PMM Config folder (Sysmon 11 create + 26 delete, rule PMM-Tamper)
    $probe = Join-Path $ConfigDir "$marker.txt"
    Set-Content -Path $probe -Value 'Protect My Machine health check probe - safe to delete' -Encoding ASCII
    Start-Sleep -Seconds 2
    Remove-Item $probe -Force
    $e = Wait-ForEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 11 -Since $t0 -Match { (Get-EventField $_ 'TargetFilename') -eq $probe }
    if ($e -and (Get-EventField $e 'RuleName') -match 'PMM-Tamper') { Add-Check 'Live tests' 'Tamper detection - file created (11)' 'PASS' "Rule $(Get-EventField $e 'RuleName')" }
    elseif ($e) { Add-Check 'Live tests' 'Tamper detection - file created (11)' 'WARN' "Recorded but tagged '$(Get-EventField $e 'RuleName')' instead of PMM-Tamper" 'Deploy the latest sysmonconfig-pmm.xml (PMM-Tamper rules first).' }
    else { Add-Check 'Live tests' 'Tamper detection - file created (11)' 'FAIL' 'Not recorded' "Sysmon64.exe -c `"$ConfigDir\sysmonconfig-pmm.xml`"" }
    $e = Wait-ForEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 26, 23 -Since $t0 -Match { (Get-EventField $_ 'TargetFilename') -eq $probe }
    if ($e) { Add-Check 'Live tests' 'Tamper detection - file deleted (26)' 'PASS' "Rule $(Get-EventField $e 'RuleName')" }
    else { Add-Check 'Live tests' 'Tamper detection - file deleted (26)' 'FAIL' 'Not recorded' 'Deploy the latest sysmonconfig-pmm.xml.' }
}

# ================================================================== 9. Dependencies
Invoke-Section 'Dependencies' {
    $wu = Get-Service wuauserv -ErrorAction SilentlyContinue
    if ($wu -and $wu.StartType -ne 'Disabled') {
        try { $null = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); Add-Check 'Dependencies' 'Windows Update Agent' 'PASS' "Available (service $($wu.Status))" }
        catch { Add-Check 'Dependencies' 'Windows Update Agent' 'FAIL' "COM object failed: $($_.Exception.Message)" 'Windows Update components may need repair.' }
    } else { Add-Check 'Dependencies' 'Windows Update Agent' 'FAIL' 'Windows Update service disabled' 'Patching is blocked; check who disabled wuauserv.' }

    $wg = Get-Command winget.exe -ErrorAction SilentlyContinue
    if (-not $wg) { $wg = Get-ChildItem "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue | Sort-Object FullName | Select-Object -Last 1 }
    if ($wg) { Add-Check 'Dependencies' 'winget (app updates and inventory)' 'PASS' 'Found' }
    else { Add-Check 'Dependencies' 'winget (app updates and inventory)' 'WARN' 'Not found' 'Install App Installer from the Microsoft Store / Company Portal.' }

    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if ($mp.RealTimeProtectionEnabled) { Add-Check 'Dependencies' 'Defender real-time protection' 'PASS' 'On' }
        else { Add-Check 'Dependencies' 'Defender real-time protection' 'FAIL' 'Off' 'Turn it on, or confirm another AV is active.' }
        $age = [int]$mp.AntivirusSignatureAge
        Add-Check 'Dependencies' 'Defender signatures' $(if ($age -le 1) { 'PASS' } elseif ($age -le 3) { 'WARN' } else { 'FAIL' }) "$age day(s) old" 'Update-MpSignature'
        if ($mp.IsTamperProtected) { Add-Check 'Dependencies' 'Defender Tamper Protection' 'PASS' 'On' }
        else { Add-Check 'Dependencies' 'Defender Tamper Protection' 'WARN' 'Off' 'Turn on centrally in Intune (Endpoint security > Antivirus).' }
    } catch { Add-Check 'Dependencies' 'Microsoft Defender' 'INFO' 'Status not available (another AV, or Defender passive)' }

    $target = if ($Settings -and $Settings.OffBoxExportPath) { $Settings.OffBoxExportPath } else { $env:OneDriveCommercial }
    if (-not $target) { $target = Get-ChildItem 'HKCU:\Software\Microsoft\OneDrive\Accounts' -ErrorAction SilentlyContinue | ForEach-Object { (Get-ItemProperty $_.PSPath).UserFolder } | Where-Object { $_ } | Select-Object -First 1 }
    if (-not $target) { Add-Check 'Dependencies' 'Off-box export target' 'WARN' 'None found' 'Sign in to OneDrive for Business or set OffBoxExportPath in settings.json.' }
    elseif (Test-Path $target) { Add-Check 'Dependencies' 'Off-box export target' 'PASS' "$target reachable" }
    else { Add-Check 'Dependencies' 'Off-box export target' 'FAIL' "$target not reachable" 'Check the path or OneDrive sync.' }
}

# ================================================================== optional: run the jobs now
if ($RunJobs) {
    Invoke-Section 'Running jobs now' {
        $rh = Join-Path $LogsDir 'RunHistory.csv'
        foreach ($j in $Jobs | Where-Object Safe) {
            $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $j.Task -ErrorAction SilentlyContinue
            if (-not $t) { Add-Check 'Run now' "Run $($j.Task)" 'SKIP' 'Task not registered'; continue }
            $before = if (Test-Path $rh) { @(Import-Csv $rh).Count } else { 0 }
            $startAt = Get-Date
            Write-Host "  Starting $($j.Task) ..." -ForegroundColor Gray
            Start-ScheduledTask -TaskPath $TaskPath -TaskName $j.Task
            Start-Sleep -Seconds 3
            $deadline = (Get-Date).AddMinutes(45)
            $lastDot = Get-Date
            while ((Get-TaskState $TaskPath $j.Task) -in 'Running', 'Unknown' -and (Get-Date) -lt $deadline) {
                Start-Sleep -Seconds 10
                if (((Get-Date) - $lastDot).TotalMinutes -ge 1) { Write-Host "    ... still running ($([int]((Get-Date) - $startAt).TotalMinutes) min)" -ForegroundColor DarkGray; $lastDot = Get-Date }
            }
            $info = Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $j.Task
            $new = @()
            if (Test-Path $rh) { $new = @(Import-Csv $rh | Select-Object -Skip $before | Where-Object Component -eq $j.Component) }
            $secs = [int]((Get-Date) - $startAt).TotalSeconds
            if ((Get-TaskState $TaskPath $j.Task) -eq 'Running') { Add-Check 'Run now' "Run $($j.Task)" 'WARN' 'Still running after 45 minutes' 'Check it later in RunHistory.csv; a very large Sysmon log makes the first runs slow.' }
            elseif (-not $new) { Add-Check 'Run now' "Run $($j.Task)" 'FAIL' ("Task ended (0x{0:X8}) without logging a run" -f [int64]$info.LastTaskResult) "Run it by hand to see the error: & '$ScriptsDir\$($j.Script)'" }
            elseif ($new[-1].Outcome -eq 'Error') { Add-Check 'Run now' "Run $($j.Task)" 'FAIL' "Error: $($new[-1].Error)" "Get-Content $LogsDir\$($j.Component)_$(Get-Date -Format yyyyMM).log -Tail 30" }
            else { Add-Check 'Run now' "Run $($j.Task)" 'PASS' "$($new[-1].Outcome) in $secs s, findings $($new[-1].Findings)" }
        }
    }
}

# ================================================================== optional: alert path
if ($TestAlert) {
    Invoke-Section 'Alert channels' {
        if (-not $ModuleOk) { Add-Check 'Alerts' 'Test alert' 'FAIL' 'Module could not be loaded'; return }
        Send-PmmAlert -Title 'Health check TEST alert' -Message "This is a test from Test-PMMHealth.ps1 on $env:COMPUTERNAME. No action needed." -Severity High -Component 'HealthCheck'
        $e = Wait-ForEvent -LogName Application -Id 4201 -Since $Started -Match { $_.Message -match 'Health check TEST alert' } -TimeoutSec 10
        if ($e) { Add-Check 'Alerts' 'Alert event (4201)' 'PASS' 'Written' } else { Add-Check 'Alerts' 'Alert event (4201)' 'FAIL' 'Not written' }
        $answer = Read-Host '  Did you see the pop-up (and the Teams message, if configured)? [Y/N]'
        if ($answer -match '^[Yy]') { Add-Check 'Alerts' 'Alert received by you' 'PASS' 'Confirmed' }
        else { Add-Check 'Alerts' 'Alert received by you' 'FAIL' 'Not received' 'Pop-ups: check Windows notifications/Focus Assist. Teams: check TeamsWebhookUrl and the workflow run history.' }
    }
}

# ================================================================== summary, report, logging
$fail = @($Results | Where-Object Status -eq 'FAIL')
$warn = @($Results | Where-Object Status -eq 'WARN')
$pass = @($Results | Where-Object Status -eq 'PASS')
$overall = if ($fail) { 'UNHEALTHY' } elseif ($warn) { 'HEALTHY WITH WARNINGS' } else { 'HEALTHY' }
$color   = if ($fail) { 'Red' } elseif ($warn) { 'Yellow' } else { 'Green' }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$reportDir = if (Test-Path $ReportsDir) { $ReportsDir } else { $env:TEMP }
$csv  = Join-Path $reportDir "HealthCheck_$stamp.csv"
$html = Join-Path $reportDir "HealthCheck_$stamp.html"
try {
    $Results | Export-Csv $csv -NoTypeInformation -Encoding UTF8
    $bg = @{ PASS = '#d4edda'; WARN = '#fff3cd'; FAIL = '#f8d7da'; INFO = '#ffffff'; SKIP = '#eeeeee' }
    $rowsHtml = foreach ($r in ($Results | Sort-Object @{ e = { @{ FAIL = 0; WARN = 1; PASS = 2; INFO = 3; SKIP = 4 }[$_.Status] } }, Area)) {
        "<tr style='background:$($bg[$r.Status])'><td><b>$($r.Status)</b></td><td>$([Net.WebUtility]::HtmlEncode($r.Area))</td><td>$([Net.WebUtility]::HtmlEncode($r.Check))</td><td>$([Net.WebUtility]::HtmlEncode($r.Detail))</td><td>$([Net.WebUtility]::HtmlEncode($r.Fix))</td></tr>"
    }
    @"
<html><head><meta charset='utf-8'><title>Protect My Machine - health check</title>
<style>body{font-family:Segoe UI,Arial;margin:24px;color:#1a1a1a}h1{color:#1f3864}table{border-collapse:collapse;width:100%;font-size:12px}
th{background:#1f3864;color:#fff;text-align:left;padding:6px}td{border-bottom:1px solid #ddd;padding:5px;vertical-align:top}</style></head>
<body><h1>Protect My Machine - health check: $overall</h1>
<p>$env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm') - $($pass.Count) passed, $($warn.Count) warnings, $($fail.Count) failures - version $HealthVersion</p>
<table><tr><th>Status</th><th>Area</th><th>Check</th><th>Detail</th><th>How to fix</th></tr>
$($rowsHtml -join "`n")
</table></body></html>
"@ | Set-Content -Path $html -Encoding UTF8
} catch { Write-Warning "Could not write the report: $($_.Exception.Message)" }

Write-Host ''
Write-Host ("RESULT: {0}  ({1} passed, {2} warnings, {3} failures)" -f $overall, $pass.Count, $warn.Count, $fail.Count) -ForegroundColor $color
if ($fail) { Write-Host 'Failures:' -ForegroundColor Red; $fail | ForEach-Object { Write-Host ("  - [{0}] {1}: {2}" -f $_.Area, $_.Check, $_.Detail) -ForegroundColor Red } }
Write-Host "Report: $html" -ForegroundColor Cyan

if ($run) {
    $run.Findings = $fail.Count + $warn.Count; $run.High = $fail.Count; $run.Medium = $warn.Count
    try { Complete-PmmRun -Run $run -Outcome $overall -Summary "$($pass.Count) passed, $($warn.Count) warnings, $($fail.Count) failures. Report: $html" } catch { }
}
if ($fail -and -not $NoAlerts -and $ModuleOk) {
    $list = ($fail | Select-Object -First 6 | ForEach-Object { "$($_.Check): $($_.Detail)" }) -join ' | '
    try { Send-PmmAlert -Title "Protect My Machine health check: $($fail.Count) failure(s)" -Message $list -Severity High -Component 'HealthCheck' } catch { }
}
if ($fail) { exit 2 } elseif ($warn) { exit 1 } else { exit 0 }
