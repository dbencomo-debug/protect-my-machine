#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Protect My Machine - DETECT: autostart / persistence monitoring (what file monitoring misses).

.DESCRIPTION
    Snapshots every common persistence mechanism (MITRE ATT&CK TA0003) and alerts on anything new or changed:
      Run/RunOnce keys (HKLM, HKCU, WOW64), Winlogon Shell/Userinit, Image File Execution Options debuggers,
      SilentProcessExit monitors, AppInit_DLLs, LSA packages, startup folders, ALL scheduled tasks,
      ALL services (path/account/start mode), WMI event subscriptions, Office add-ins, and netsh helper DLLs.
    Each entry records the referenced binary and its signer; unsigned new entries are escalated.
    Approve legitimate changes with -AcceptChanges.
#>
[CmdletBinding()]
param([switch]$Baseline, [switch]$AcceptChanges, [switch]$NoAlerts)

$ErrorActionPreference = 'Continue'
Import-Module (Join-Path $PSScriptRoot 'PMM.Common.psm1') -Force
$C = 'Persistence'
$run = Start-PmmRun -Component $C
$stateDir = Join-Path (Get-PmmPath Baselines) 'Persistence'; New-Item $stateDir -ItemType Directory -Force | Out-Null
$baseFile = Join-Path $stateDir 'baseline.json'

function New-Entry($Category, $Location, $Name, $Value) {
    $path = Resolve-PmmCommandPath ([string]$Value)
    [pscustomobject]@{ Key = "$Category|$Location|$Name".ToLower(); Category = $Category; Location = $Location; Name = $Name
                       Value = [string]$Value; Binary = $path; Signer = $(if ($path) { Get-PmmFileSigner $path } else { '' }) }
}

function Get-PersistenceState {
    # Registry autostart values
    $runKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
               'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
               'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
               'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    foreach ($k in $runKeys) {
        $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if ($p) { $p.PSObject.Properties | Where-Object Name -notlike 'PS*' | ForEach-Object { New-Entry 'RunKey' $k $_.Name $_.Value } }
    }
    $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    New-Entry 'Winlogon' 'HKLM Winlogon' 'Shell' $wl.Shell
    New-Entry 'Winlogon' 'HKLM Winlogon' 'Userinit' $wl.Userinit
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
        $d = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Debugger
        if ($d) { New-Entry 'IFEO-Debugger' 'IFEO' $_.PSChildName $d }
    }
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue | ForEach-Object {
        $m = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).MonitorProcess
        if ($m) { New-Entry 'SilentProcessExit' 'SilentProcessExit' $_.PSChildName $m }
    }
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
        $a = (Get-ItemProperty $k -ErrorAction SilentlyContinue).AppInit_DLLs
        if ($a) { New-Entry 'AppInit' $k 'AppInit_DLLs' $a }
    }
    $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
    foreach ($n in 'Security Packages','Authentication Packages','Notification Packages') { New-Entry 'LSA' 'Lsa' $n (($lsa.$n) -join ',') }
    (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NetSh' -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object Name -notlike 'PS*' |
        ForEach-Object { New-Entry 'NetshHelper' 'NetSh' $_.Name $_.Value }
    foreach ($app in 'Word','Excel','Outlook','PowerPoint') {
        foreach ($hive in 'HKCU','HKLM') {
            Get-ChildItem "$($hive):\SOFTWARE\Microsoft\Office\$app\Addins" -ErrorAction SilentlyContinue | ForEach-Object {
                New-Entry 'OfficeAddin' "$hive $app" $_.PSChildName ((Get-ItemProperty $_.PSPath).LoadBehavior)
            }
        }
    }
    # Startup folders
    foreach ($f in "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp", "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup") {
        Get-ChildItem $f -File -Force -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
            $target = if ($_.Extension -eq '.lnk') { (New-Object -ComObject WScript.Shell).CreateShortcut($_.FullName).TargetPath } else { $_.FullName }
            New-Entry 'StartupFolder' $f $_.Name $target
        }
    }
    # Scheduled tasks (all, including \Microsoft\ - attackers hide there)
    Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
        $a = $_.Actions | Select-Object -First 1
        $val = if ($a.Execute) { "$($a.Execute) $($a.Arguments)".Trim() } elseif ($a.ClassId) { "COM:$($a.ClassId)" } else { '' }
        $e = New-Entry 'ScheduledTask' $_.TaskPath $_.TaskName $val
        $e | Add-Member NoteProperty RunAs $_.Principal.UserId -PassThru
    }
    # Services
    Get-CimInstance Win32_Service | ForEach-Object {
        $e = New-Entry 'Service' 'Services' $_.Name $_.PathName
        $e | Add-Member NoteProperty RunAs "$($_.StartName)|$($_.StartMode)" -PassThru
    }
    # WMI event subscriptions
    foreach ($cls in '__EventFilter','__EventConsumer','__FilterToConsumerBinding') {
        Get-CimInstance -Namespace root\subscription -ClassName $cls -ErrorAction SilentlyContinue | ForEach-Object {
            $name = if ($_.Name) { $_.Name } else { "$($_.Filter) -> $($_.Consumer)" }
            $val  = @($_.Query, $_.CommandLineTemplate, $_.ExecutablePath, $_.ScriptText) | Where-Object { $_ } | Select-Object -First 1
            New-Entry "WMI$cls" 'root\subscription' $name $val
        }
    }
}

try {
    $current = @(Get-PersistenceState | Where-Object { $_ })
    if ($Baseline -or -not (Test-Path $baseFile)) {
        Save-PmmJson -Object @{ Created = (Get-Date).ToString('s'); By = "$env:USERDOMAIN\$env:USERNAME"; Entries = $current } -Path $baseFile
        Complete-PmmRun -Run $run -Outcome 'BaselineCreated' -Summary "$($current.Count) autostart entries baselined."
        return
    }
    $base = Read-PmmJson $baseFile
    $diff = @(Compare-PmmSnapshot -Reference $base.Entries -Current $current -Key 'Key' -Properties 'Value','Signer','RunAs')
    $findings = foreach ($d in $diff) {
        $o = if ($d.After) { $d.After } else { $d.Before }
        $sev = switch -Wildcard ($o.Category) {
            'WMI*'              { 'Critical' }
            'IFEO-Debugger'     { 'Critical' }
            'SilentProcessExit' { 'Critical' }
            'LSA'               { 'Critical' }
            'AppInit'           { 'Critical' }
            'Winlogon'          { 'Critical' }
            default             { if ($d.Change -eq 'Removed') { 'Medium' } else { 'High' } }
        }
        if ($d.Change -ne 'Removed' -and $o.Signer -like 'Unsigned*') { $sev = 'Critical' }
        if ($o.Category -eq 'Service' -and $d.Change -eq 'Changed' -and $d.Detail -match '^RunAs' -and $d.Detail -notmatch 'Value') { $sev = 'Medium' }  # start-mode toggles
        [pscustomobject]@{ Severity = $sev; Change = $d.Change; Category = $o.Category; Name = $o.Name; Location = $o.Location; Value = $o.Value; Signer = $o.Signer; Detail = $d.Detail }
    }
    $findings = @($findings | Sort-Object { -(Get-SeverityRank $_.Severity) })

    if ($AcceptChanges) {
        Save-PmmJson -Object @{ Created = (Get-Date).ToString('s'); By = "$env:USERDOMAIN\$env:USERNAME"; Entries = $current } -Path $baseFile
        $findings | Select-Object *, @{ n = 'AcceptedBy'; e = { "$env:USERDOMAIN\$env:USERNAME" } }, @{ n = 'AcceptedAt'; e = { (Get-Date).ToString('s') } } |
            Export-Csv (Join-Path $stateDir 'accepted-changes.csv') -Append -NoTypeInformation -Encoding UTF8
        Complete-PmmRun -Run $run -Outcome 'ChangesAccepted' -Summary "$($findings.Count) change(s) accepted."
        return
    }
    foreach ($f in $findings) { Add-PmmFindingCount $run $f.Severity }
    if ($findings) {
        $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        $findings | Export-Csv (Join-Path (Get-PmmPath Reports) "Persistence_$stamp.csv") -NoTypeInformation -Encoding UTF8
        Write-PmmHtmlReport -Title 'Persistence / autostart changes' -Path (Join-Path (Get-PmmPath Reports) "Persistence_$stamp.html") -Findings $findings `
            -IntroHtml '<p>Software installs and updates legitimately add services and tasks. Verify each entry, then run <b>Watch-PMMPersistence.ps1 -AcceptChanges</b>.</p>'
        if (-not $NoAlerts) {
            foreach ($f in $findings | Where-Object Severity -in 'Critical','High' | Select-Object -First 10) {
                Send-PmmAlert -Component $C -Severity $f.Severity -Title "$($f.Change) $($f.Category): $($f.Name)" -Message "$($f.Value) | Signer: $($f.Signer) $($f.Detail)"
            }
        }
    }
    Complete-PmmRun -Run $run -Outcome $(if ($findings) { 'ChangesDetected' } else { 'NoChanges' }) -Summary "$($current.Count) entries checked, $($findings.Count) change(s)."
}
catch { Complete-PmmRun -Run $run -ErrorText (Get-PmmErrorText $_); throw }
