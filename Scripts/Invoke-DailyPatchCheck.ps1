#Requires -Version 5.1
<#
.SYNOPSIS
    Daily Windows patch check with user confirmation and critical-vulnerability alerting.

.DESCRIPTION
    - Searches Windows Update (or the WSUS / Microsoft Update source configured on this machine)
      for updates that are available but not yet installed.
    - If nothing is pending, logs the result and exits quietly.
    - If updates are pending, shows a desktop notification and a confirmation dialog asking
      whether to proceed with patching now.
    - If ANY pending update is rated "Critical" by the Microsoft Security Response Center (MSRC),
      the notification and dialog become a high-priority alert advising that it is preferable
      to patch IMMEDIATELY, listing the KBs and CVEs involved.
    - If a critical patch is postponed, a one-off reminder is scheduled (default: 4 hours later).
    - EVERY run is recorded, even when nothing is pending or you postpone:
        * PatchCheck_yyyyMM.log      - detailed text log (each line tagged with the run ID)
        * PatchRunHistory.csv        - one row per run: start/end, pending, critical, your decision,
                                       installed / failed counts and KBs, reboot status, outcome
        * PatchInstallDetails.csv    - one row per update attempted: KB, title, severity, CVEs, result
        * Windows Application event log, source "DailyPatchCheck" (event 4100 info/warn/error,
          event 4101 = run summary)

.PARAMETER Register
    Installs the script as a daily scheduled task for the current user (runs elevated, interactive).

.PARAMETER Unregister
    Removes the daily task and any pending reminder task.

.PARAMETER RunTime
    Daily run time used with -Register. Default 09:00.

.PARAMETER ReminderHours
    Hours until a reminder when CRITICAL patches are postponed. 0 disables reminders. Default 4.

.PARAMETER IncludeMicrosoftUpdate
    Also search Microsoft Update (Office, .NET and other Microsoft products), not only Windows Update.

.PARAMETER IncludeDrivers
    Include driver updates in the search (excluded by default).

.EXAMPLE
    # One-time setup (run from an elevated PowerShell window)
    .\Invoke-DailyPatchCheck.ps1 -Register -RunTime 08:30 -IncludeMicrosoftUpdate

.EXAMPLE
    # Run a check right now
    .\Invoke-DailyPatchCheck.ps1

.NOTES
    Run with Windows PowerShell 5.1 (powershell.exe) as Administrator - installing updates requires elevation.
    The scheduled task runs only while you are logged on, so the confirmation dialog is visible to you.
#>
[CmdletBinding()]
param(
    [switch]$Register,
    [switch]$Unregister,
    [string]$RunTime = '09:00',
    [ValidateRange(0, 24)][int]$ReminderHours = 4,
    [switch]$IncludeMicrosoftUpdate,
    [switch]$IncludeDrivers,
    [string]$TaskName = 'Daily Patch Check',
    [string]$InstallDir = (Join-Path $env:ProgramData 'PatchCheck')
)

$ErrorActionPreference = 'Stop'
$LogFile        = Join-Path $InstallDir ("PatchCheck_{0:yyyyMM}.log" -f (Get-Date))
$EventSource    = 'DailyPatchCheck'
$ReminderTask   = "$TaskName - Critical Reminder"
$MicrosoftUpdateServiceId = '7971f918-a847-4430-9279-4a52d1efe18d'
$HistoryFile    = Join-Path $InstallDir 'PatchRunHistory.csv'
$DetailFile     = Join-Path $InstallDir 'PatchInstallDetails.csv'
$RunId          = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + ([guid]::NewGuid().ToString().Substring(0,4))

# State of this run - filled in as the script progresses and written to the history file at the end
$Run = [ordered]@{
    RunId          = $RunId
    StartTime      = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    EndTime        = ''
    DurationMin    = ''
    Computer       = $env:COMPUTERNAME
    User           = "$env:USERDOMAIN\$env:USERNAME"
    Elevated       = $false
    Pending        = 0
    Critical       = 0
    Important      = 0
    CVEs           = 0
    UserDecision   = 'N/A'
    Installed      = 0
    Failed         = 0
    InstalledKBs   = ''
    FailedKBs      = ''
    RebootRequired = $false
    RebootDecision = 'N/A'
    Outcome        = 'Started'
    Error          = ''
}

#region ---------- Helpers ----------
function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Log {
    param([string]$Message, [ValidateSet('Info','Warning','Error')][string]$Level = 'Info')
    if (-not (Test-Path $InstallDir)) { New-Item -Path $InstallDir -ItemType Directory -Force | Out-Null }
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] [Run {2}] {3}' -f (Get-Date), $Level.ToUpper(), $RunId, $Message
    Add-Content -Path $LogFile -Value $line
    Write-Verbose $line
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) {
            New-EventLog -LogName Application -Source $EventSource
        }
        $type = @{ Info = 'Information'; Warning = 'Warning'; Error = 'Error' }[$Level]
        Write-EventLog -LogName Application -Source $EventSource -EntryType $type -EventId 4100 -Message "[Run $RunId] $Message"
    } catch { }   # event log is best effort
}

function Show-Toast {
    param([string]$Title, [string]$Body, [switch]$Urgent)
    try {
        [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
        [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
        $t = [System.Security.SecurityElement]::Escape($Title)
        $b = [System.Security.SecurityElement]::Escape($Body)
        $scenario = if ($Urgent) { ' scenario="reminder"' } else { '' }
        $audio    = if ($Urgent) { '<audio src="ms-winsoundevent:Notification.Looping.Alarm2" loop="false"/>' } else { '' }
        $toastXml = "<toast$scenario><visual><binding template=`"ToastGeneric`"><text>$t</text><text>$b</text></binding></visual>$audio<actions><action content=`"Dismiss`" arguments=`"dismiss`" activationType=`"system`"/></actions></toast>"
        $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
        $xml.LoadXml($toastXml)
        $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
        $appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
    } catch {
        Write-Log "Toast notification could not be shown: $($_.Exception.Message)" 'Warning'
    }
}

function Show-Prompt {
    param([string]$Title, [string]$Text, [switch]$Critical, [switch]$YesNo)
    Add-Type -AssemblyName System.Windows.Forms
    $owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false }
    $buttons = if ($YesNo) { [System.Windows.Forms.MessageBoxButtons]::YesNo } else { [System.Windows.Forms.MessageBoxButtons]::OK }
    $icon    = if ($Critical) { [System.Windows.Forms.MessageBoxIcon]::Warning } else { [System.Windows.Forms.MessageBoxIcon]::Information }
    try   { [System.Windows.Forms.MessageBox]::Show($owner, $Text, $Title, $buttons, $icon) }
    finally { $owner.Dispose() }
}

function Register-PatchTask {
    if (-not (Test-IsAdmin)) { throw 'Run -Register from an elevated (Administrator) PowerShell window.' }
    if (-not (Test-Path $InstallDir)) { New-Item -Path $InstallDir -ItemType Directory -Force | Out-Null }
    $target = Join-Path $InstallDir 'Invoke-DailyPatchCheck.ps1'
    if ($PSCommandPath -ne $target) { Copy-Item -Path $PSCommandPath -Destination $target -Force }

    $extra = @()
    if ($IncludeMicrosoftUpdate) { $extra += '-IncludeMicrosoftUpdate' }
    if ($IncludeDrivers)         { $extra += '-IncludeDrivers' }
    $extra += "-ReminderHours $ReminderHours"
    $arg = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$target`" $($extra -join ' ')"

    $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
    $trigger   = New-ScheduledTaskTrigger -Daily -At $RunTime
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                    -ExecutionTimeLimit (New-TimeSpan -Hours 4) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
        -Description 'Daily check for pending Windows updates; asks for confirmation and flags critical vulnerabilities.' -Force | Out-Null
    Write-Log "Scheduled task '$TaskName' registered to run daily at $RunTime (script: $target)."
    Write-Host "Done. '$TaskName' will run daily at $RunTime. Log folder: $InstallDir" -ForegroundColor Green
}

function Unregister-PatchTask {
    foreach ($n in @($TaskName, $ReminderTask)) {
        if (Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $n -Confirm:$false
            Write-Host "Removed scheduled task '$n'."
        }
    }
    Write-Log 'Scheduled tasks removed.'
}

function Register-CriticalReminder {
    if ($ReminderHours -le 0) { return }
    $at = (Get-Date).AddHours($ReminderHours)
    $daily = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $action = if ($daily) { $daily.Actions[0] } else {
        New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`""
    }
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $ReminderTask -Action $action -Trigger (New-ScheduledTaskTrigger -Once -At $at) `
        -Principal $principal -Settings $settings -Description 'One-off reminder for postponed critical patches.' -Force | Out-Null
    Write-Log ("Critical patches postponed - reminder scheduled for {0:yyyy-MM-dd HH:mm}." -f $at) 'Warning'
}
#endregion

function Write-RunSummary {
    $end = Get-Date
    $Run.EndTime     = $end.ToString('yyyy-MM-dd HH:mm:ss')
    $Run.DurationMin = [math]::Round(($end - [datetime]$Run.StartTime).TotalMinutes, 1)
    try {
        if (-not (Test-Path $InstallDir)) { New-Item -Path $InstallDir -ItemType Directory -Force | Out-Null }
        [pscustomobject]$Run | Export-Csv -Path $HistoryFile -Append -NoTypeInformation -Encoding UTF8
    } catch {
        Add-Content -Path $LogFile -Value "Could not write run history: $($_.Exception.Message)"
    }
    $text = "RUN SUMMARY | Outcome: $($Run.Outcome) | Pending: $($Run.Pending) (Critical: $($Run.Critical)) | " +
            "Decision: $($Run.UserDecision) | Installed: $($Run.Installed) [$($Run.InstalledKBs)] | " +
            "Failed: $($Run.Failed) [$($Run.FailedKBs)] | Reboot required: $($Run.RebootRequired) ($($Run.RebootDecision)) | " +
            "Duration: $($Run.DurationMin) min"
    if ($Run.Error) { $text += " | Error: $($Run.Error)" }
    $level = if ($Run.Failed -gt 0 -or $Run.Error) { 'Error' } elseif ($Run.Critical -gt 0 -and $Run.Installed -eq 0) { 'Warning' } else { 'Info' }
    Add-Content -Path $LogFile -Value ('{0:yyyy-MM-dd HH:mm:ss} [{1}] [Run {2}] {3}' -f (Get-Date), $level.ToUpper(), $RunId, $text)
    Add-Content -Path $LogFile -Value ('-' * 100)
    try {
        $type = @{ Info = 'Information'; Warning = 'Warning'; Error = 'Error' }[$level]
        Write-EventLog -LogName Application -Source $EventSource -EntryType $type -EventId 4101 -Message "[Run $RunId] $text"
    } catch { }
}

#region ---------- Windows Update ----------
function Get-PendingUpdates {
    $session  = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'DailyPatchCheck'
    $searcher = $session.CreateUpdateSearcher()

    if ($IncludeMicrosoftUpdate) {
        $svcMgr = New-Object -ComObject Microsoft.Update.ServiceManager
        if (-not ($svcMgr.Services | Where-Object { $_.ServiceID -eq $MicrosoftUpdateServiceId })) {
            $svcMgr.AddService2($MicrosoftUpdateServiceId, 7, '') | Out-Null
        }
        $searcher.ServerSelection = 3          # ssOthers
        $searcher.ServiceID       = $MicrosoftUpdateServiceId
    }

    $criteria = if ($IncludeDrivers) { 'IsInstalled=0 and IsHidden=0' } else { "IsInstalled=0 and IsHidden=0 and Type='Software'" }
    Write-Log "Searching for updates (criteria: $criteria)..."
    $result = $searcher.Search($criteria)

    $list = foreach ($u in $result.Updates) {
        [pscustomobject]@{
            Title      = $u.Title
            KB         = ($u.KBArticleIDs | ForEach-Object { "KB$_" }) -join ', '
            Severity   = if ([string]::IsNullOrWhiteSpace($u.MsrcSeverity)) { 'Unrated' } else { $u.MsrcSeverity }
            CVEs       = @($u.CveIDs)
            Category   = ($u.Categories | Select-Object -First 1).Name
            NeedsReboot= ($u.InstallationBehavior.RebootBehavior -ne 0)
            ComObject  = $u
        }
    }
    [pscustomobject]@{ Session = $session; Updates = @($list) }
}

function Install-PendingUpdates {
    param($Session, $Updates)
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $Updates) {
        if (-not $u.ComObject.EulaAccepted) { $u.ComObject.AcceptEula() }
        $coll.Add($u.ComObject) | Out-Null
    }

    Write-Log "Downloading $($coll.Count) update(s)..."
    $dl = $Session.CreateUpdateDownloader()
    $dl.Updates = $coll
    $dlRes = $dl.Download()
    Write-Log "Download finished (result code $([int]$dlRes.ResultCode))." 

    Write-Log "Installing $($coll.Count) update(s)..."
    $inst = $Session.CreateUpdateInstaller()
    $inst.Updates = $coll
    $res = $inst.Install()

    $codes = @{ 0='Not started'; 1='In progress'; 2='Succeeded'; 3='Succeeded with errors'; 4='Failed'; 5='Aborted' }
    $items = for ($i = 0; $i -lt $coll.Count; $i++) {
        $r  = $res.GetUpdateResult($i)
        $u  = $Updates[$i]
        $ok = ([int]$r.ResultCode -in 2, 3)
        $item = [pscustomobject]@{
            RunId     = $RunId
            Time      = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
            Computer  = $env:COMPUTERNAME
            KB        = $u.KB
            Title     = $u.Title
            Severity  = $u.Severity
            CVEs      = ($u.CVEs -join ' ')
            Result    = $codes[[int]$r.ResultCode]
            Installed = $ok
            HResult   = ('0x{0:X8}' -f $r.HResult)
            NeedsReboot = $r.RebootRequired
        }
        Write-Log ("INSTALL {0}: {1} [{2}] -> {3}{4}" -f $(if ($ok) { 'OK' } else { 'FAILED' }), $u.KB, $u.Title, $item.Result,
                   $(if (-not $ok) { " (HResult $($item.HResult))" })) $(if ($ok) { 'Info' } else { 'Error' })
        $item
    }
    try { $items | Export-Csv -Path $DetailFile -Append -NoTypeInformation -Encoding UTF8 }
    catch { Write-Log "Could not write install details: $($_.Exception.Message)" 'Warning' }

    [pscustomobject]@{
        Overall        = $codes[[int]$res.ResultCode]
        RebootRequired = $res.RebootRequired
        Items          = @($items)
        Details        = @($items | ForEach-Object { "$($_.KB) $($_.Title) -> $($_.Result)" })
    }
}
#endregion

#region ---------- Main ----------
$IsCheckRun = -not ($Register -or $Unregister)
try {
    if ($Unregister) { Unregister-PatchTask; return }
    if ($Register)   { Register-PatchTask;   return }

    $Run.Elevated = Test-IsAdmin
    Write-Log ("RUN STARTED on {0} as {1} (elevated: {2})." -f $env:COMPUTERNAME, $Run.User, $Run.Elevated)

    if (-not (Test-IsAdmin)) {
        Write-Log 'Not running elevated - updates can be detected but not installed.' 'Warning'
    }

    $scan    = Get-PendingUpdates
    $updates = $scan.Updates

    $Run.Pending = $updates.Count
    if ($updates.Count -eq 0) {
        Write-Log 'No pending updates. System is up to date.'
        $Run.Outcome = 'UpToDate'
        return
    }

    $critical  = @($updates | Where-Object Severity -eq 'Critical')
    $important = @($updates | Where-Object Severity -eq 'Important')
    $cveCount  = (@($updates | ForEach-Object { $_.CVEs }) | Sort-Object -Unique).Count
    $Run.Critical = $critical.Count; $Run.Important = $important.Count; $Run.CVEs = $cveCount

    $summary = ($updates | ForEach-Object {
        $cve = if ($_.CVEs.Count) { "  [$(($_.CVEs | Select-Object -First 5) -join ', ')$(if ($_.CVEs.Count -gt 5) { ', ...' })]" } else { '' }
        " - [$($_.Severity)] $($_.Title)$cve"
    }) -join "`n"
    Write-Log ("{0} pending update(s): {1} Critical, {2} Important, {3} CVE(s) referenced.`n{4}" -f `
        $updates.Count, $critical.Count, $important.Count, $cveCount, $summary) ($(if ($critical.Count) { 'Warning' } else { 'Info' }))

    if ($critical.Count -gt 0) {
        $kbs = ($critical | ForEach-Object { $_.KB }) -join ', '
        Show-Toast -Urgent -Title 'CRITICAL security patches available' `
            -Body "$($critical.Count) update(s) fix CRITICAL vulnerabilities ($kbs). It is preferable to patch IMMEDIATELY."
        $title = 'CRITICAL VULNERABILITIES - Patch immediately recommended'
        $text  = "WARNING: $($critical.Count) of $($updates.Count) pending update(s) remediate vulnerabilities rated CRITICAL by Microsoft.`n`n" +
                 "It is strongly advised to patch IMMEDIATELY to reduce exposure to exploitation.`n`n" +
                 "Pending updates:`n$summary`n`n" +
                 "Proceed with patching now?"
    } else {
        Show-Toast -Title 'Updates available' -Body "$($updates.Count) update(s) are ready to install."
        $title = 'Updates available'
        $text  = "$($updates.Count) update(s) are available ($($important.Count) rated Important).`n`n$summary`n`nProceed with patching now?"
    }

    $answer = Show-Prompt -Title $title -Text $text -Critical:($critical.Count -gt 0) -YesNo

    if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) {
        $Run.UserDecision = 'Postponed'
        $Run.Outcome      = if ($critical.Count) { 'PostponedWithCritical' } else { 'Postponed' }
        Write-Log 'User postponed patching.' ($(if ($critical.Count) { 'Warning' } else { 'Info' }))
        if ($critical.Count -gt 0) {
            Register-CriticalReminder
            if ($ReminderHours -gt 0) {
                Show-Prompt -Critical -Title 'Patching postponed' `
                    -Text "Critical patches were NOT installed. You will be reminded again in $ReminderHours hour(s)." | Out-Null
            }
        }
        return
    }

    if (-not (Test-IsAdmin)) {
        Show-Prompt -Critical -Title 'Administrator rights needed' `
            -Text 'Patching needs Administrator rights. Re-run this script from an elevated PowerShell window.' | Out-Null
        Write-Log 'Install requested but process is not elevated.' 'Error'
        $Run.UserDecision = 'Approved'
        $Run.Outcome = 'NotElevated'
        return
    }

    $Run.UserDecision = 'Approved'
    Write-Log 'User confirmed. Starting patch installation.'
    Show-Toast -Title 'Patching started' -Body 'Downloading and installing updates. You will be notified when finished.'
    $result = Install-PendingUpdates -Session $scan.Session -Updates $updates
    $ok   = @($result.Items | Where-Object Installed)
    $bad  = @($result.Items | Where-Object { -not $_.Installed })
    $Run.Installed      = $ok.Count
    $Run.Failed         = $bad.Count
    $Run.InstalledKBs   = ($ok  | ForEach-Object { if ($_.KB) { $_.KB } else { $_.Title } }) -join '; '
    $Run.FailedKBs      = ($bad | ForEach-Object { if ($_.KB) { $_.KB } else { $_.Title } }) -join '; '
    $Run.RebootRequired = [bool]$result.RebootRequired
    $Run.Outcome        = if ($bad.Count -eq 0) { 'Installed' } elseif ($ok.Count -gt 0) { 'PartiallyInstalled' } else { 'InstallFailed' }

    # Clear any outstanding reminder once patching ran
    Get-ScheduledTask -TaskName $ReminderTask -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false

    $msg = "Patching finished: $($result.Overall).`n`n$($result.Details -join "`n")"
    Write-Log $msg
    if ($result.RebootRequired) {
        $reboot = Show-Prompt -Title 'Restart required' -YesNo `
            -Text "$msg`n`nA restart is required to complete installation. Restart now? (Save your work first.)"
        if ($reboot -eq [System.Windows.Forms.DialogResult]::Yes) {
            Write-Log 'User approved restart.'
            $Run.RebootDecision = 'RestartedNow'
            Write-RunSummary; $IsCheckRun = $false     # record the run before the machine restarts
            Restart-Computer -Force
        } else {
            Write-Log 'Restart postponed by user.' 'Warning'
            $Run.RebootDecision = 'Postponed'
            Show-Toast -Urgent:($critical.Count -gt 0) -Title 'Restart pending' -Body 'Updates will not be fully applied until you restart.'
        }
    } else {
        Show-Prompt -Title 'Patching complete' -Text $msg | Out-Null
    }
}
catch {
    $Run.Outcome = 'Error'
    $Run.Error   = $_.Exception.Message
    Write-Log "Patch check failed: $($_.Exception.Message)" 'Error'
    Show-Toast -Title 'Patch check failed' -Body $_.Exception.Message
    throw
}
finally {
    if ($IsCheckRun) { Write-RunSummary }
}
#endregion
