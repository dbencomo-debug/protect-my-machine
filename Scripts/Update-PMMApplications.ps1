#Requires -Version 5.1
<#
.SYNOPSIS
    Protect My Machine - PROTECT: third-party application patching (complements Invoke-DailyPatchCheck.ps1,
    which covers Windows/Microsoft updates only).

.DESCRIPTION
    Uses winget to list applications with newer versions (browsers, PDF readers, 7-Zip, Java, Zoom, ...).
    Shows the list and asks for confirmation before upgrading - same confirm-first model as the patch check.
    Every run and every upgrade result is logged (Logs\Apps_*.log, Logs\RunHistory.csv, Reports\AppUpdates_*.csv).

.PARAMETER Exclude
    winget IDs never to upgrade automatically (e.g. line-of-business pinned versions).
.PARAMETER Silent
    Upgrade without the confirmation dialog (use only once you trust the process).
#>
[CmdletBinding()]
param([string[]]$Exclude = @(), [switch]$Silent)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PMM.Common.psm1') -Force
$C = 'Apps'
$run = Start-PmmRun -Component $C
try {
    if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) { throw 'winget (App Installer) is not available for this user.' }
    $out = (Invoke-PmmNative winget.exe @('upgrade', '--include-unknown', '--accept-source-agreements', '--disable-interactivity')).Output
    $hdr = $out | Select-String -Pattern '^Name\s+Id\s+Version\s+Available' | Select-Object -First 1
    $apps = @()
    if ($hdr) {
        $h = $hdr.Line; $iId = $h.IndexOf('Id'); $iVer = $h.IndexOf('Version'); $iAv = $h.IndexOf('Available'); $iSrc = $h.IndexOf('Source')
        $apps = @($out | Select-Object -Skip ($hdr.LineNumber + 1) | Where-Object { $_.Length -gt $iAv -and $_ -notmatch 'upgrades available|^-+$' } | ForEach-Object {
            [pscustomobject]@{ Name = $_.Substring(0, $iId).Trim(); Id = $_.Substring($iId, $iVer - $iId).Trim(); Version = $_.Substring($iVer, $iAv - $iVer).Trim()
                               Available = if ($iSrc -gt 0 -and $_.Length -gt $iSrc) { $_.Substring($iAv, $iSrc - $iAv).Trim() } else { $_.Substring($iAv).Trim() } }
        } | Where-Object { $_.Id -and $_.Id -notin $Exclude })
    }
    if (-not $apps) { Complete-PmmRun -Run $run -Outcome 'UpToDate' -Summary 'No application updates available.'; return }

    $list = ($apps | ForEach-Object { " - $($_.Name): $($_.Version) -> $($_.Available)" }) -join "`n"
    Write-PmmLog $C "$($apps.Count) application update(s) available:`n$list"
    $go = $Silent
    if (-not $Silent) {
        Add-Type -AssemblyName System.Windows.Forms
        $owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true }
        $ans = [System.Windows.Forms.MessageBox]::Show($owner, "$($apps.Count) application update(s) available:`n`n$list`n`nUpdate now? (Save your work - apps may close.)", 'Application updates', 'YesNo', 'Information')
        $owner.Dispose(); $go = ($ans -eq 'Yes')
    }
    if (-not $go) { Complete-PmmRun -Run $run -Outcome 'Postponed' -Summary "$($apps.Count) update(s) postponed by user."; return }

    $results = foreach ($a in $apps) {
        Write-PmmLog $C "Upgrading $($a.Id) $($a.Version) -> $($a.Available)"
        $wg = Invoke-PmmNative winget.exe @('upgrade', '--id', $a.Id, '--exact', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity')
        $code = $wg.ExitCode
        $ok = ($code -eq 0)
        Write-PmmLog $C ("UPGRADE {0}: {1} (exit 0x{2:X8})" -f $(if ($ok) { 'OK' } else { 'FAILED' }), $a.Id, $code) $(if ($ok) { 'Info' } else { 'Error' })
        [pscustomobject]@{ RunId = $run.RunId; Time = (Get-Date).ToString('s'); Name = $a.Name; Id = $a.Id; From = $a.Version; To = $a.Available; Result = $(if ($ok) { 'Installed' } else { 'Failed' }); ExitCode = ('0x{0:X8}' -f $code) }
    }
    $results | Export-Csv (Join-Path (Get-PmmPath Reports) ("AppUpdates_{0:yyyyMMdd-HHmmss}.csv" -f (Get-Date))) -NoTypeInformation -Encoding UTF8
    $okN = @($results | Where-Object Result -eq 'Installed').Count; $badN = @($results | Where-Object Result -eq 'Failed').Count
    if ($badN) { $run.Findings = $badN; $run.Medium = $badN; Send-PmmAlert -Component $C -Severity Medium -Title "$badN application update(s) failed" -Message ((($results | ? Result -eq 'Failed').Id) -join ', ') }
    Complete-PmmRun -Run $run -Outcome $(if ($badN -eq 0) { 'Installed' } elseif ($okN) { 'PartiallyInstalled' } else { 'InstallFailed' }) `
        -Summary "Installed: $okN [$((($results | ? Result -eq 'Installed').Id) -join '; ')] Failed: $badN"
}
catch { Complete-PmmRun -Run $run -ErrorText (Get-PmmErrorText $_); throw }
