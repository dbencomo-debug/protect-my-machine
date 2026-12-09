#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Protect My Machine - RESPOND: evidence collection, containment and release.

.DESCRIPTION
    -Collect   Volatile + log evidence package (run FIRST, before changing anything):
               processes with command line, parent, hash and signer; network connections with owning process;
               DNS cache; ARP/routes; logged-on sessions; services; scheduled tasks; autostart snapshot;
               firewall policy; Defender status/threat history; recent files in Downloads/Temp; prefetch list;
               event logs (Security, System, Sysmon, PowerShell, Defender) exported as .evtx for the last N hours.
               A SHA-256 manifest of every file is written for chain of custody, then everything is zipped.
    -Isolate   Network containment with Windows Firewall: exports the current firewall policy, then blocks ALL
               inbound and outbound traffic except IsolationAllowList (settings.json - e.g. SOC/EDR addresses)
               and DNS/DHCP to the configured servers. Teams, Outlook and VPN will stop working.
    -Release   Restores the firewall policy saved by -Isolate.
    -Scan      Updates Defender signatures and runs a full scan.
    -StopProcess <PID>  Captures details of the process, then terminates it.

    All actions ask for confirmation (use -Force to skip) and are logged with an incident ID.

.EXAMPLE
    .\Invoke-PMMIncidentResponse.ps1 -Collect -Hours 72
    .\Invoke-PMMIncidentResponse.ps1 -Isolate
    .\Invoke-PMMIncidentResponse.ps1 -Release
#>
[CmdletBinding()]
param(
    [switch]$Collect, [switch]$Isolate, [switch]$Release, [switch]$Scan,
    [int]$StopProcess, [int]$Hours = 48, [string]$IncidentId, [switch]$Force
)

$ErrorActionPreference = 'Continue'
Import-Module (Join-Path $PSScriptRoot 'PMM.Common.psm1') -Force
$C = 'Respond'
$run = Start-PmmRun -Component $C
$settings = Get-PmmSettings
if (-not $IncidentId) { $IncidentId = 'INC-' + (Get-Date -Format 'yyyyMMdd-HHmm') }
$fwBackup = Join-Path (Get-PmmPath Evidence) 'firewall-before-isolation.wfw'

function Confirm-Action([string]$Text) {
    if ($Force) { return $true }
    $a = Read-Host "$Text  Type YES to continue"
    $a -eq 'YES'
}

try {
    if (-not ($Collect -or $Isolate -or $Release -or $Scan -or $StopProcess)) { throw 'Choose an action: -Collect, -Isolate, -Release, -Scan or -StopProcess <PID>.' }
    $done = @()

    if ($Collect) {
        $out = Join-Path (Get-PmmPath Evidence) "$IncidentId`_$env:COMPUTERNAME`_$(Get-Date -Format 'yyyyMMdd-HHmmss')"
        New-Item $out -ItemType Directory -Force | Out-Null
        Write-PmmLog $C "[$IncidentId] Evidence collection started -> $out"
        $since = (Get-Date).AddHours(-$Hours)
        function Save($Name, $Data) { $Data | Export-Csv (Join-Path $out "$Name.csv") -NoTypeInformation -Encoding UTF8 }
        function SaveText($Name, $Cmd) { try { & $Cmd 2>&1 | Out-File (Join-Path $out "$Name.txt") -Encoding UTF8 } catch { "$_" | Out-File (Join-Path $out "$Name.txt") } }

        # Volatile first (order of volatility)
        $procs = Get-CimInstance Win32_Process
        $pmap = @{}; foreach ($p in $procs) { $pmap[[int]$p.ProcessId] = $p }
        Save 'processes' ($procs | ForEach-Object {
            $hash = if ($_.ExecutablePath) { (Get-FileHash $_.ExecutablePath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash }
            $owner = try { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction Stop; "$($o.Domain)\$($o.User)" } catch { '' }
            [pscustomobject]@{ PID = $_.ProcessId; PPID = $_.ParentProcessId; Parent = $pmap[[int]$_.ParentProcessId].Name; Name = $_.Name
                               Path = $_.ExecutablePath; CommandLine = $_.CommandLine; Owner = $owner; Created = $_.CreationDate
                               SHA256 = $hash; Signer = (Get-PmmFileSigner $_.ExecutablePath) } })
        Save 'net_tcp' (Get-NetTCPConnection -ErrorAction SilentlyContinue | ForEach-Object {
            [pscustomobject]@{ State = $_.State; Local = "$($_.LocalAddress):$($_.LocalPort)"; Remote = "$($_.RemoteAddress):$($_.RemotePort)"
                               PID = $_.OwningProcess; Process = $pmap[[int]$_.OwningProcess].Name; Path = $pmap[[int]$_.OwningProcess].ExecutablePath; Created = $_.CreationTime } })
        Save 'net_udp' (Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, OwningProcess, @{ n = 'Process'; e = { $pmap[[int]$_.OwningProcess].Name } })
        Save 'dns_cache' (Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object Entry, Data, Type, TimeToLive)
        SaveText 'arp' { arp.exe -a }
        SaveText 'routes' { route.exe print }
        SaveText 'ipconfig' { ipconfig.exe /all }
        SaveText 'sessions' { query.exe user }
        SaveText 'net_sessions' { net.exe session }
        Save 'services' (Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName)
        Save 'scheduled_tasks' (Get-ScheduledTask | ForEach-Object { [pscustomobject]@{ Task = "$($_.TaskPath)$($_.TaskName)"; State = $_.State; RunAs = $_.Principal.UserId
                                 Action = (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | '); Author = $_.Author; Date = $_.Date } })
        Save 'local_admins' (Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Select-Object Name, ObjectClass, PrincipalSource)
        Save 'local_users' (Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, SID)
        Save 'defender_status' (Get-MpComputerStatus -ErrorAction SilentlyContinue)
        Save 'defender_threats' (Get-MpThreatDetection -ErrorAction SilentlyContinue)
        Save 'defender_prefs' (Get-MpPreference -ErrorAction SilentlyContinue | Select-Object Exclusion*, Disable*, AttackSurfaceReductionRules_*)
        $recentDirs = "$env:USERPROFILE\Downloads", "$env:TEMP", "$env:SystemRoot\Temp", "$env:PUBLIC", "$env:APPDATA"
        Save 'recent_files' ($recentDirs | ForEach-Object { Get-ChildItem $_ -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object LastWriteTime -gt $since } |
            Select-Object FullName, Length, CreationTime, LastWriteTime, @{ n = 'SHA256'; e = { if ($_.Length -lt 100MB) { (Get-FileHash $_.FullName -ErrorAction SilentlyContinue).Hash } } })
        Save 'prefetch' (Get-ChildItem "$env:SystemRoot\Prefetch" -Filter *.pf -ErrorAction SilentlyContinue | Select-Object Name, CreationTime, LastWriteTime)
        & netsh.exe advfirewall export (Join-Path $out 'firewall_policy.wfw') | Out-Null
        Save 'firewall_rules_enabled' (Get-NetFirewallRule -Enabled True -ErrorAction SilentlyContinue | Select-Object DisplayName, Direction, Action, Profile, Program)

        # Autostart snapshot (re-use the persistence monitor's latest baseline + current diff report)
        Copy-Item (Join-Path (Get-PmmPath Baselines) 'Persistence\baseline.json') (Join-Path $out 'persistence_baseline.json') -ErrorAction SilentlyContinue

        # Event logs as .evtx for the window
        $ms = [int64]((Get-Date) - $since).TotalMilliseconds
        $logs = 'Security','System','Application','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-PowerShell/Operational',
                'Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-WMI-Activity/Operational'
        foreach ($l in $logs) {
            $file = Join-Path $out (($l -replace '[\\/ ]', '_') + '.evtx')
            & wevtutil.exe epl "$l" "$file" /q:"*[System[TimeCreated[timediff(@SystemTime) <= $ms]]]" 2>$null
        }
        # PMM reports from the window
        $rep = Join-Path $out 'pmm_reports'; New-Item $rep -ItemType Directory -Force | Out-Null
        Get-ChildItem (Get-PmmPath Reports) -File | Where-Object LastWriteTime -gt $since | Copy-Item -Destination $rep
        Copy-Item (Join-Path (Get-PmmPath Logs) 'RunHistory.csv') $rep -ErrorAction SilentlyContinue

        # Chain of custody
        $manifest = Get-ChildItem $out -File -Recurse | ForEach-Object { [pscustomobject]@{ File = $_.FullName.Substring($out.Length + 1); Size = $_.Length; SHA256 = (Get-FileHash $_.FullName).Hash } }
        $manifest | Export-Csv (Join-Path $out 'MANIFEST_SHA256.csv') -NoTypeInformation -Encoding UTF8
        @"
Incident:     $IncidentId
Computer:     $env:COMPUTERNAME
Collected by: $env:USERDOMAIN\$env:USERNAME
Collected at: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')
Window:       last $Hours hours
Files:        $($manifest.Count)
"@ | Set-Content (Join-Path $out 'CHAIN_OF_CUSTODY.txt') -Encoding UTF8
        Compress-Archive -Path "$out\*" -DestinationPath "$out.zip" -Force
        $zipHash = (Get-FileHash "$out.zip").Hash
        Write-PmmLog $C "[$IncidentId] Evidence package $out.zip SHA256=$zipHash ($($manifest.Count) files)"
        Write-Host "Evidence package: $out.zip`nSHA256: $zipHash`nCopy it to secure storage and record the hash in the incident ticket." -ForegroundColor Green
        $done += "Collected ($($manifest.Count) files, SHA256 $zipHash)"
    }

    if ($StopProcess) {
        $p = Get-CimInstance Win32_Process -Filter "ProcessId=$StopProcess"
        if (-not $p) { throw "Process $StopProcess not found." }
        $info = "PID $StopProcess $($p.Name) | $($p.ExecutablePath) | $($p.CommandLine) | SHA256 $((Get-FileHash $p.ExecutablePath -ErrorAction SilentlyContinue).Hash)"
        Write-PmmLog $C "[$IncidentId] Process details before termination: $info"
        if (Confirm-Action "Terminate $($p.Name) (PID $StopProcess)?") { Stop-Process -Id $StopProcess -Force; Write-PmmLog $C "[$IncidentId] Terminated PID $StopProcess" Warning; $done += "Stopped PID $StopProcess" }
    }

    if ($Isolate) {
        if (Confirm-Action 'ISOLATE this machine? All network traffic except the allow-list will be blocked (Teams/Outlook/VPN will drop).') {
            & netsh.exe advfirewall export "$fwBackup" | Out-Null
            if (-not (Test-Path $fwBackup)) { throw 'Could not back up the firewall policy - isolation aborted.' }
            $allow = @($settings.IsolationAllowList | Where-Object { $_ })
            Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block -NotifyOnListen False
            Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' } | Disable-NetFirewallRule
            $dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object ServerAddresses | Select-Object -Unique)
            New-NetFirewallRule -DisplayName 'PMM-Isolation-DHCP' -Direction Outbound -Protocol UDP -RemotePort 67 -Action Allow | Out-Null
            if ($dns) { New-NetFirewallRule -DisplayName 'PMM-Isolation-DNS' -Direction Outbound -Protocol UDP -RemotePort 53 -RemoteAddress $dns -Action Allow | Out-Null }
            if ($allow) {
                New-NetFirewallRule -DisplayName 'PMM-Isolation-AllowOut' -Direction Outbound -RemoteAddress $allow -Action Allow | Out-Null
                New-NetFirewallRule -DisplayName 'PMM-Isolation-AllowIn'  -Direction Inbound  -RemoteAddress $allow -Action Allow | Out-Null
            }
            Write-PmmLog $C "[$IncidentId] MACHINE ISOLATED. Allow-list: $($allow -join ', '). Firewall backup: $fwBackup" Warning
            Send-PmmAlert -Component $C -Severity Critical -Title 'Machine isolated' -Message "Incident $IncidentId - network isolation active. Release with -Release."
            $done += 'Isolated'
        }
    }

    if ($Release) {
        if (-not (Test-Path $fwBackup)) { throw "No firewall backup found at $fwBackup - restore the policy manually." }
        if (Confirm-Action 'Release isolation and restore the previous firewall policy?') {
            & netsh.exe advfirewall import "$fwBackup" | Out-Null
            Get-NetFirewallRule -DisplayName 'PMM-Isolation-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            Rename-Item $fwBackup ("firewall-before-isolation_restored_{0:yyyyMMdd-HHmmss}.wfw" -f (Get-Date))
            Write-PmmLog $C "[$IncidentId] Isolation released, firewall policy restored." Warning
            $done += 'Released'
        }
    }

    if ($Scan) {
        Write-PmmLog $C "[$IncidentId] Updating signatures and starting full Defender scan."
        Update-MpSignature -ErrorAction SilentlyContinue
        Start-MpScan -ScanType FullScan
        $t = Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object InitialDetectionTime -gt $run.StartTime
        Write-PmmLog $C "[$IncidentId] Full scan finished. New detections: $(@($t).Count)"
        $done += "Scanned ($(@($t).Count) detections)"
    }
    Complete-PmmRun -Run $run -Outcome 'Completed' -Summary "[$IncidentId] $($done -join '; ')"
}
catch { Complete-PmmRun -Run $run -ErrorText (Get-PmmErrorText $_); throw }
