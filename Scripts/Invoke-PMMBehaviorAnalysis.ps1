#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Protect My Machine - DETECT: behavioural analysis (learns what is normal for THIS machine, flags what is new).

.DESCRIPTION
    Rule-based detection (Invoke-PMMLogAnalysis.ps1) catches known-bad. This script catches the UNKNOWN by
    profiling normal behaviour from Sysmon + Security logs and scoring deviations:

      Novelty (never seen during the learning period)
        - new process lineage            parent.exe -> child.exe
        - new executable hash            (same name, different binary = possible replacement)
        - new outbound destination       process -> registered domain / remote port
        - new DNS domain per process
        - logon at an unusual hour       interactive/RDP/unlock logon in an hour with no history
      Volume (statistical: today vs. mean + 3 standard deviations of the daily history)
        - processes started, outbound connections, DNS queries, failed logons, files created

    Learning: the first BehaviorLearningDays (default 14) only build the profile. After that, each daily run
    scores anomalies, alerts if the day's risk score is high, then folds the day into the profile.
    Items unseen for BehaviorRetentionDays (default 90) age out. Profile: Baselines\Behavior\profile.json

.PARAMETER Hours   Window analysed per run (default 24). Run once a day.
.PARAMETER Reset   Discard the profile and restart learning (e.g. after a rebuild).
#>
[CmdletBinding()]
param([int]$Hours = 24, [switch]$Reset, [switch]$NoAlerts)

$ErrorActionPreference = 'Continue'
Import-Module (Join-Path $PSScriptRoot 'PMM.Common.psm1') -Force
$C = 'Behavior'
$run = Start-PmmRun -Component $C
$settings = Get-PmmSettings
$dir = Join-Path (Get-PmmPath Baselines) 'Behavior'; New-Item $dir -ItemType Directory -Force | Out-Null
$profileFile = Join-Path $dir 'profile.json'
$since = (Get-Date).AddHours(-$Hours)
$today = (Get-Date).ToString('yyyy-MM-dd')

# Weights used to compute the daily risk score
$W = @{ Lineage = 3; Hash = 4; Destination = 2; Domain = 1; LogonHour = 5; Volume = 4 }
$RiskyParents = 'winword.exe','excel.exe','powerpnt.exe','outlook.exe','acrord32.exe','msedge.exe','chrome.exe','firefox.exe','wmiprvse.exe','services.exe'

function Get-RegDomain([string]$q) { $p = $q.TrimEnd('.').ToLower().Split('.'); if ($p.Count -ge 3 -and $p[-2].Length -le 3 -and $p[-1].Length -eq 2) { ($p[-3..-1]) -join '.' } elseif ($p.Count -ge 2) { ($p[-2..-1]) -join '.' } else { $q } }
function Name([string]$p) { Get-PmmFileName $p }

try {
    if ($Reset -and (Test-Path $profileFile)) { Move-Item $profileFile (Join-Path $dir ("profile_reset_{0:yyyyMMdd-HHmmss}.json" -f (Get-Date))) }
    $prof = Read-PmmJson $profileFile
    if (-not $prof) { $prof = [pscustomobject]@{ Created = $today; Days = @(); Lineage = @{}; Hashes = @{}; Destinations = @{}; Domains = @{}; LogonHours = @{}; Volume = @() } }
    # JSON -> hashtables
    $P = @{}
    foreach ($k in 'Lineage','Hashes','Destinations','Domains','LogonHours') {
        $P[$k] = @{}; if ($prof.$k) { foreach ($pp in $prof.$k.PSObject.Properties) { $P[$k][$pp.Name] = $pp.Value } }
    }
    $days   = @($prof.Days)
    $volume = @($prof.Volume)
    if ($days -contains $today) { Write-PmmLog $C "Today already folded into profile - analysing without re-learning." }

    # ---------------- Collect today's observations ----------------
    $sm  = @(Get-PmmEvents -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 1,3,11,22 -StartTime $since)
    $sec = @(Get-PmmEvents -LogName Security -Id 4624,4625 -StartTime $since)
    if (-not $sm) { throw 'No Sysmon events available - install Sysmon first (Install-PMMLogging.ps1).' }

    $obs = @{ Lineage = @{}; Hashes = @{}; Destinations = @{}; Domains = @{}; LogonHours = @{} }
    foreach ($e in $sm) {
        switch ($e.Id) {
            1  { $obs.Lineage["$(Name $e.ParentImage)>$(Name $e.Image)"] = $e
                 $sha = if ("$($e.Hashes)" -match 'SHA256=([A-F0-9]{64})') { $Matches[1] } else { '' }
                 if ($sha) { $obs.Hashes["$(Name $e.Image)|$sha"] = $e } }
            3  { if ($e.Initiated -eq 'true' -and $e.DestinationIp -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|::1|fe80)') {
                     $dst = if ($e.DestinationHostname) { Get-RegDomain $e.DestinationHostname } else { ($e.DestinationIp -replace '\.\d+$', '.0/24') }
                     $obs.Destinations["$(Name $e.Image)>$dst`:$($e.DestinationPort)"] = $e } }
            22 { if ($e.QueryName) { $obs.Domains["$(Name $e.Image)>$(Get-RegDomain $e.QueryName)"] = $e } }
        }
    }
    foreach ($e in $sec | Where-Object { $_.Id -eq 4624 -and $_.LogonType -in '2','7','10','11' -and $_.TargetUserName -notmatch '\$$|^(DWM|UMFD)-' }) {
        $obs.LogonHours["$($e.TargetUserName.ToLower())|$($e.Time.ToString('ddd'))|$($e.Time.Hour)"] = $e
    }
    $vol = [pscustomobject]@{
        Date = $today
        Processes = @($sm | Where-Object Id -eq 1).Count
        Connections = @($sm | Where-Object Id -eq 3).Count
        DnsQueries = @($sm | Where-Object Id -eq 22).Count
        FilesCreated = @($sm | Where-Object Id -eq 11).Count
        FailedLogons = @($sec | Where-Object Id -eq 4625).Count
    }

    $learning = $days.Count -lt [int]$settings.BehaviorLearningDays
    $anoms = New-Object System.Collections.Generic.List[object]
    if (-not $learning) {
        foreach ($k in $obs.Lineage.Keys) { if (-not $P.Lineage.ContainsKey($k)) {
            $e = $obs.Lineage[$k]; $par = ($k -split '>')[0]
            $sev = if ($par -in $RiskyParents) { 'High' } else { 'Medium' }
            $anoms.Add([pscustomobject]@{ Severity = $sev; Type = 'New process lineage'; Item = $k; Score = $W.Lineage * $(if ($sev -eq 'High') { 2 } else { 1 }); Time = $e.Time; Detail = "$($e.CommandLine)" }) } }
        foreach ($k in $obs.Hashes.Keys) {
            $exe = ($k -split '\|')[0]
            $knownForName = @($P.Hashes.Keys | Where-Object { $_ -like "$exe|*" })
            if (-not $P.Hashes.ContainsKey($k) -and $knownForName) {
                $e = $obs.Hashes[$k]
                $sev = if ($e.Signature -match 'Microsoft' -or $e.Image -match '\\Windows\\') { 'Medium' } else { 'High' }
                $anoms.Add([pscustomobject]@{ Severity = $sev; Type = 'Known program, new binary hash'; Item = $exe; Score = $W.Hash; Time = $e.Time; Detail = "$($e.Image) $k (often a legitimate update - verify publisher)" }) } }
        foreach ($k in $obs.Destinations.Keys) { if (-not $P.Destinations.ContainsKey($k)) {
            $e = $obs.Destinations[$k]
            $anoms.Add([pscustomobject]@{ Severity = 'Medium'; Type = 'New outbound destination'; Item = $k; Score = $W.Destination; Time = $e.Time; Detail = "$($e.Image) -> $($e.DestinationIp):$($e.DestinationPort)" }) } }
        $newDomains = @($obs.Domains.Keys | Where-Object { -not $P.Domains.ContainsKey($_) })
        foreach ($k in $newDomains) {
            $proc = ($k -split '>')[0]
            if ($proc -notin 'msedge.exe','chrome.exe','firefox.exe','ms-teams.exe','msedgewebview2.exe') {   # browsing novelty is normal
                $e = $obs.Domains[$k]
                $anoms.Add([pscustomobject]@{ Severity = 'Medium'; Type = 'New domain for process'; Item = $k; Score = $W.Domain; Time = $e.Time; Detail = "$($e.QueryName) by $($e.Image)" }) } }
        foreach ($k in $obs.LogonHours.Keys) {
            $u, $dow, $h = $k -split '\|'
            $hourSeen = @($P.LogonHours.Keys | Where-Object { $_ -like "$u|*|$h" })
            if (-not $hourSeen) {
                $e = $obs.LogonHours[$k]
                $anoms.Add([pscustomobject]@{ Severity = 'High'; Type = 'Logon at unusual hour'; Item = $k; Score = $W.LogonHour; Time = $e.Time; Detail = "$u logon type $($e.LogonType) at $($e.Time) from $($e.IpAddress)" }) } }
        # Volume anomalies (need at least 7 days of history)
        if ($volume.Count -ge 7) {
            foreach ($m in 'Processes','Connections','DnsQueries','FilesCreated','FailedLogons') {
                $vals = @($volume | ForEach-Object { [double]$_.$m })
                $mean = ($vals | Measure-Object -Average).Average
                $sd   = [math]::Sqrt((($vals | ForEach-Object { [math]::Pow($_ - $mean, 2) }) | Measure-Object -Sum).Sum / $vals.Count)
                $limit = $mean + [math]::Max(3 * $sd, 0.5 * $mean + 5)
                if ($vol.$m -gt $limit) {
                    $anoms.Add([pscustomobject]@{ Severity = $(if ($m -eq 'FailedLogons') { 'High' } else { 'Medium' }); Type = 'Volume spike'; Item = $m; Score = $W.Volume; Time = Get-Date
                                                  Detail = "Today $($vol.$m) vs. normal $([math]::Round($mean)) (+/- $([math]::Round($sd)))" })
                }
            }
        }
    }

    # ---------------- Learn: fold today into the profile ----------------
    if ($days -notcontains $today) {
        foreach ($k in $obs.Keys) {
            foreach ($i in $obs[$k].Keys) {
                if ($P[$k].ContainsKey($i)) { $P[$k][$i].LastSeen = $today; $P[$k][$i].Days = [int]$P[$k][$i].Days + 1 }
                else { $P[$k][$i] = [pscustomobject]@{ FirstSeen = $today; LastSeen = $today; Days = 1 } }
            }
        }
        $days += $today
        $volume = @($volume) + $vol | Select-Object -Last 60
    }
    # Age out stale entries
    $cut = (Get-Date).AddDays(-[int]$settings.BehaviorRetentionDays).ToString('yyyy-MM-dd')
    foreach ($k in @($P.Keys)) { foreach ($i in @($P[$k].Keys)) { if ($P[$k][$i].LastSeen -lt $cut) { $P[$k].Remove($i) } } }
    Save-PmmJson -Object ([ordered]@{ Created = $prof.Created; Updated = (Get-Date).ToString('s'); Days = @($days | Select-Object -Last 365)
        Lineage = $P.Lineage; Hashes = $P.Hashes; Destinations = $P.Destinations; Domains = $P.Domains; LogonHours = $P.LogonHours; Volume = $volume }) -Path $profileFile

    # ---------------- Score, report, alert ----------------
    $risk = ($anoms | Measure-Object Score -Sum).Sum; if (-not $risk) { $risk = 0 }
    $level = if ($risk -ge 40 -or @($anoms | Where-Object Severity -eq 'High').Count -ge 3) { 'High' } elseif ($risk -ge 15) { 'Medium' } else { 'Low' }
    Add-Content (Join-Path $dir 'risk-history.csv') ("{0},{1},{2},{3}" -f $today, $risk, $level, $anoms.Count)
    foreach ($a in $anoms) { Add-PmmFindingCount $run $a.Severity }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $sorted = @($anoms | Sort-Object @{ e = { -(Get-SeverityRank $_.Severity) } }, @{ e = { -$_.Score } })
    $sorted | Export-Csv (Join-Path (Get-PmmPath Reports) "Behavior_$stamp.csv") -NoTypeInformation -Encoding UTF8
    $status = if ($learning) { "LEARNING - day $($days.Count) of $($settings.BehaviorLearningDays); no anomalies scored yet." } else { "Daily risk score: <b>$risk</b> ($level)" }
    Write-PmmHtmlReport -Title 'Behavioural Analysis' -Path (Join-Path (Get-PmmPath Reports) "Behavior_$stamp.html") -Findings $sorted `
        -IntroHtml "<p>$status | Profile: $($P.Lineage.Count) lineages, $($P.Hashes.Count) binaries, $($P.Destinations.Count) destinations, $($P.Domains.Count) domains.</p><p>Today: $($vol.Processes) processes, $($vol.Connections) connections, $($vol.DnsQueries) DNS queries, $($vol.FailedLogons) failed logons.</p>"

    if (-not $NoAlerts -and -not $learning -and $level -eq 'High') {
        $top = ($sorted | Select-Object -First 6 | ForEach-Object { "$($_.Type): $($_.Item)" }) -join "`n"
        Send-PmmAlert -Component $C -Severity High -Title "Unusual behaviour today (risk score $risk)" -Message $top
    }
    Complete-PmmRun -Run $run -Outcome $(if ($learning) { 'Learning' } else { 'Completed' }) -Summary "Risk $risk ($level), $($anoms.Count) anomalies, profile days $($days.Count)."
}
catch { Complete-PmmRun -Run $run -ErrorText (Get-PmmErrorText $_); throw }
