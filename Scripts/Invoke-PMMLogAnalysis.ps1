#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Protect My Machine - DETECT: daily log analysis (rule-based detections mapped to MITRE ATT&CK).

.DESCRIPTION
    Reviews the last N hours (default 24) of Security, System, Sysmon, PowerShell and Defender logs and
    applies ~70 detections covering: log/defence tampering, credential theft, suspicious command lines and
    LOLBins, Office macro abuse, persistence (services, tasks, WMI, Run keys), account and group changes,
    brute force, RDP, Defender detections / ASR blocks, and changes to monitored critical folders.
    Also checks logging HEALTH: a silent Sysmon or Security log is itself an alert (blind spot).

    Output: Reports\LogAnalysis_<date>.html + .csv, alerts for Critical/High, run record in RunHistory.csv.
    Tune with -SuppressRule or by adding exclusions to $Allow below after the first week.

.PARAMETER Hours         Look-back window. Default from settings (24).
.PARAMETER SuppressRule  Rule names to skip (known false positives).
#>
[CmdletBinding()]
param([int]$Hours, [string[]]$SuppressRule = @(), [switch]$NoAlerts)

$ErrorActionPreference = 'Continue'
Import-Module (Join-Path $PSScriptRoot 'PMM.Common.psm1') -Force
$C = 'LogAnalysis'
$run = Start-PmmRun -Component $C
$settings = Get-PmmSettings
if (-not $Hours) { $Hours = [int]$settings.LogAnalysisHours }
$since = (Get-Date).AddHours(-$Hours)
$F = New-Object System.Collections.Generic.List[object]

# Paths/processes that are allowed to do noisy things (tune here)
$Allow = @{
    CommandLine = @('\\ProtectMyMachine\\Scripts\\', 'Invoke-DailyPatchCheck', 'CompatTelRunner', 'MpCmdRun')
}

function Add-Finding {
    param([string]$Rule, [string]$Severity, [string]$Mitre, $Time, [string]$Detail, [string]$Process = '', [string]$User = '')
    if ($Rule -in $SuppressRule) { return }
    $F.Add([pscustomobject]@{ Time = $Time; Severity = $Severity; Rule = $Rule; Mitre = $Mitre; Process = $Process; User = $User; Detail = ($Detail -replace '\s+', ' ').Trim() })
}
function Test-Allowed([string]$Text) { foreach ($a in $Allow.CommandLine) { if ($Text -match $a) { return $true } }; $false }
function Test-PrivateIp([string]$Ip) { $Ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|22[4-9]\.|23\d\.|255\.255\.255\.255|::1|fe80:|fc|fd|ff0)' }  # multicast/broadcast are local, not outbound (fix 09-Dec)

# ---------------- Suspicious command-line catalogue ----------------
$CmdRules = @(
    @{ N='LSASS dump via comsvcs/procdump';     S='Critical'; M='T1003.001'; P='comsvcs(\.dll)?[^\n]*minidump|procdump[^\n]*lsass|sekurlsa|mimikatz' },
    @{ N='SAM/SECURITY hive export';            S='Critical'; M='T1003.002'; P='reg(\.exe)?\s+save\s+hklm\\(sam|security|system)\b' },
    @{ N='Shadow copy / backup deletion';       S='Critical'; M='T1490';     P='vssadmin[^\n]*delete\s+shadows|shadowcopy\s+delete|wbadmin[^\n]*delete|bcdedit[^\n]*recoveryenabled\s+no' },
    @{ N='Event log clearing command';          S='Critical'; M='T1070.001'; P='wevtutil(\.exe)?\s+(cl|clear-log)\b|Clear-EventLog' },
    @{ N='Defender disabled by command';        S='Critical'; M='T1562.001'; P='Set-MpPreference[^\n]*-Disable\w*\s+(\$true|1)|sc(\.exe)?\s+(stop|config|delete)\s+(windefend|sense|sysmon)' },
    @{ N='Defender exclusion added';            S='High';     M='T1562.001'; P='Add-MpPreference[^\n]*-Exclusion' },
    @{ N='Encoded PowerShell';                  S='High';     M='T1027';     P='\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}' },
    @{ N='PowerShell download cradle';          S='High';     M='T1105';     P='(IEX|Invoke-Expression)[^\n]*(DownloadString|Net\.WebClient|Invoke-WebRequest|iwr\s|irm\s)|DownloadString\(|DownloadFile\(' },
    @{ N='Hidden PowerShell window';            S='Medium';   M='T1564.003'; P='powershell[^\n]*\s-w(indowstyle)?\s+h(idden)?\b' },
    @{ N='Certutil download/decode';            S='High';     M='T1105';     P='certutil[^\n]*(-urlcache|-decode|-decodehex)' },
    @{ N='BITS transfer';                       S='High';     M='T1197';     P='bitsadmin[^\n]*/transfer|Start-BitsTransfer[^\n]*http' },
    @{ N='Mshta / Regsvr32 / Rundll32 script';  S='High';     M='T1218';     P='mshta(\.exe)?\s+[^\n]*(http|javascript|vbscript)|regsvr32[^\n]*/i:\s*http|rundll32[^\n]*javascript:' },
    @{ N='WMI remote process creation';         S='High';     M='T1047';     P='wmic[^\n]*process\s+call\s+create|Invoke-WmiMethod[^\n]*Win32_Process' },
    @{ N='Local user created';                  S='High';     M='T1136.001'; P='net1?(\.exe)?\s+user\s+\S+\s+\S+\s+/add|New-LocalUser' },
    @{ N='User added to Administrators';        S='Critical'; M='T1098';     P='net1?(\.exe)?\s+localgroup\s+administrators\s+\S+\s+/add|Add-LocalGroupMember[^\n]*Administrators' },
    @{ N='Scheduled task created from CLI';     S='Medium';   M='T1053.005'; P='schtasks(\.exe)?\s+/create|Register-ScheduledTask' },
    @{ N='Run key set from CLI';                S='High';     M='T1547.001'; P='reg(\.exe)?\s+add\s+[^\n]*\\CurrentVersion\\Run' },
    @{ N='Discovery commands';                  S='Medium';   M='T1087';     P='whoami(\.exe)?\s+/(all|priv|groups)|nltest[^\n]*(dclist|domain_trusts)|net1?\s+group\s+"?domain admins|AdFind|SharpHound|BloodHound' },
    @{ N='Firewall modified from CLI';          S='Medium';   M='T1562.004'; P='netsh[^\n]*advfirewall[^\n]*(set|add|delete)|Set-NetFirewallProfile[^\n]*-Enabled\s+False' },
    @{ N='MSI install from URL';                S='High';     M='T1218.007'; P='msiexec[^\n]*/q[^\n]*https?://' },
    @{ N='Remote access / tunnelling tool';     S='High';     M='T1219';     P='ngrok|cloudflared[^\n]*tunnel|plink(\.exe)?\s|AnyDesk|chisel(\.exe)?\s' }
)
$OfficeApps   = 'winword.exe','excel.exe','powerpnt.exe','outlook.exe','onenote.exe','mspub.exe','msaccess.exe'
$ShellChildren= 'cmd.exe','powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe','certutil.exe','bitsadmin.exe','msbuild.exe'
$LolBins      = 'powershell.exe','pwsh.exe','rundll32.exe','regsvr32.exe','mshta.exe','certutil.exe','msbuild.exe','installutil.exe','wscript.exe','cscript.exe','bitsadmin.exe','cmd.exe','msiexec.exe','hh.exe'
$BadTlds      = '\.(zip|mov|top|xyz|tk|ml|ga|cf|gq|pw|cc|su|ru|cn|onion|click|country|kim|work|rest|cam)$'
$RiskyDomains = 'pastebin\.com|transfer\.sh|ngrok|trycloudflare\.com|ddns\.net|duckdns\.org|no-ip|file\.io|anonfiles|temp\.sh|webhook\.site|requestbin|interact\.sh|burpcollaborator'

try {
    # ---------------- Logging health ----------------
    $sysmonSvc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    if ($sysmonSvc.Status -ne 'Running') { Add-Finding 'Sysmon not running' 'Critical' 'T1562.006' (Get-Date) "Sysmon service state: $($sysmonSvc.Status)" }
    $sysmonCount = (Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; StartTime = $since } -MaxEvents 1 -ErrorAction SilentlyContinue | Measure-Object).Count
    if ($sysmonSvc -and $sysmonCount -eq 0) { Add-Finding 'Logging blind spot: Sysmon silent' 'High' 'T1562.006' (Get-Date) "No Sysmon events in the last $Hours h" }
    $secCount = (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; StartTime = $since } -MaxEvents 1 -ErrorAction SilentlyContinue | Measure-Object).Count
    if ($secCount -eq 0) { Add-Finding 'Logging blind spot: Security log silent' 'High' 'T1562.002' (Get-Date) "No Security events in the last $Hours h (audit policy disabled or log cleared?)" }

    # ---------------- Security log ----------------
    $sec = @(Get-PmmEvents -LogName Security -Id 1102,4719,4720,4722,4724,4728,4732,4756,4740,4625,4624,4698,4946,4947,6416,4663,4688 -StartTime $since)
    foreach ($e in $sec) {
        switch ($e.Id) {
            1102 { Add-Finding 'Security log cleared' 'Critical' 'T1070.001' $e.Time "Cleared by $($e.SubjectDomainName)\$($e.SubjectUserName)" '' $e.SubjectUserName }
            4719 { Add-Finding 'Audit policy changed' 'High' 'T1562.002' $e.Time "Subcategory $($e.SubcategoryGuid) changed: $($e.AuditPolicyChanges)" '' $e.SubjectUserName }
            4720 { Add-Finding 'Local account created' 'High' 'T1136.001' $e.Time "Account $($e.TargetUserName) created" '' $e.SubjectUserName }
            4722 { Add-Finding 'Account enabled' 'Medium' 'T1098' $e.Time "Account $($e.TargetUserName) enabled" '' $e.SubjectUserName }
            4724 { Add-Finding 'Password reset by another account' 'Medium' 'T1098' $e.Time "Password of $($e.TargetUserName) reset" '' $e.SubjectUserName }
            { $_ -in 4728,4732,4756 } {
                $isAdmin = $e.TargetSid -eq 'S-1-5-32-544' -or $e.TargetUserName -match 'Admin'
                Add-Finding $(if ($isAdmin) { 'Member added to Administrators' } else { 'Member added to group' }) $(if ($isAdmin) { 'Critical' } else { 'Medium' }) 'T1098' $e.Time "$($e.MemberName) $($e.MemberSid) -> $($e.TargetDomainName)\$($e.TargetUserName)" '' $e.SubjectUserName }
            4740 { Add-Finding 'Account locked out' 'High' 'T1110' $e.Time "$($e.TargetUserName) locked out (caller: $($e.TargetDomainName))" }
            4624 {
                if ($e.LogonType -eq '10') { Add-Finding 'RDP logon' 'Medium' 'T1021.001' $e.Time "$($e.TargetDomainName)\$($e.TargetUserName) from $($e.IpAddress)" '' $e.TargetUserName }
                elseif ($e.LogonType -eq '9') { Add-Finding 'NewCredentials logon (runas /netonly, possible pass-the-hash)' 'Medium' 'T1550.002' $e.Time "$($e.TargetUserName) via $($e.ProcessName)" $e.ProcessName $e.SubjectUserName }
                elseif ($e.LogonType -eq '3' -and $e.IpAddress -and -not (Test-PrivateIp $e.IpAddress) -and $e.IpAddress -ne '-') { Add-Finding 'Network logon from public IP' 'High' 'T1078' $e.Time "$($e.TargetUserName) from $($e.IpAddress)" }
            }
            4698 { if (-not (Test-Allowed $e.TaskContent)) { Add-Finding 'Scheduled task created' 'Medium' 'T1053.005' $e.Time "$($e.TaskName)" '' $e.SubjectUserName } }
            { $_ -in 4946,4947 } { Add-Finding 'Firewall rule added/changed' 'Medium' 'T1562.004' $e.Time "$($e.RuleName) $($e.ApplicationPath)" }
            6416 { Add-Finding 'New external device connected' 'Medium' 'T1200' $e.Time "$($e.DeviceDescription) [$($e.ClassName)] $($e.DeviceId)" }
            4663 {
                if ($e.ObjectName -and $e.ProcessName -notmatch 'TiWorker|TrustedInstaller|svchost|MsMpEng') {
                    Add-Finding 'Change in monitored critical folder' 'Medium' 'T1565.001' $e.Time "$($e.ObjectName) (access $($e.AccessList))" $e.ProcessName $e.SubjectUserName }
            }
            4688 {
                if (-not $sysmonSvc) {   # use 4688 only when Sysmon is absent (avoid duplicates)
                    foreach ($r in $CmdRules) { if ($e.CommandLine -match $r.P -and -not (Test-Allowed $e.CommandLine)) { Add-Finding $r.N $r.S $r.M $e.Time $e.CommandLine $e.NewProcessName $e.SubjectUserName } }
                }
            }
        }
    }
    # Brute force (aggregate failed logons)
    $failed = $sec | Where-Object Id -eq 4625
    foreach ($g in $failed | Group-Object { "$($_.TargetUserName)|$($_.IpAddress)" }) {
        if ($g.Count -ge [int]$settings.FailedLogonThreshold) {
            $u, $ip = $g.Name -split '\|'
            Add-Finding 'Failed logon burst (brute force / password spray)' 'High' 'T1110' $g.Group[-1].Time "$($g.Count) failures for '$u' from '$ip' (status $($g.Group[0].Status)/$($g.Group[0].SubStatus))"
        }
    }

    # ---------------- System log ----------------
    foreach ($e in Get-PmmEvents -LogName System -Id 104,7045,7036,7040 -StartTime $since) {
        switch ($e.Id) {
            104  { Add-Finding 'Event log cleared' 'Critical' 'T1070.001' $e.Time "Log '$($e.Channel)' cleared by $($e.SubjectUserName)" }
            7045 { $sev = if ($e.ImagePath -match '\\(Users|Temp|ProgramData|AppData)\\|cmd(\.exe)?\s+/c|powershell|%COMSPEC%') { 'Critical' } else { 'High' }
                   Add-Finding 'New service installed' $sev 'T1543.003' $e.Time "$($e.ServiceName): $($e.ImagePath) (start $($e.StartType), account $($e.AccountName))" }
            7036 { if ("$($e.param1)" -match 'Sysmon|Microsoft Defender Antivirus|Windows Event Log|Windows Firewall|Microsoft Defender Firewall' -and "$($e.param2)" -match 'stopped') {
                       Add-Finding 'Security service stopped' 'Critical' 'T1562.001' $e.Time "$($e.param1) entered state $($e.param2)" } }
            7040 { if ("$($e.param1)" -match 'Sysmon|Defender|Event Log|Firewall|Windows Update') { Add-Finding 'Security service start type changed' 'High' 'T1562.001' $e.Time "$($e.param1): $($e.param2) -> $($e.param3)" } }
        }
    }

    # ---------------- Defender ----------------
    foreach ($e in Get-PmmEvents -LogName 'Microsoft-Windows-Windows Defender/Operational' -Id 1006,1015,1116,1117,1118,1119,1121,1122,5001,5007,5010,5012 -StartTime $since) {
        $threat = "$($e.'Threat Name') $($e.Path) $($e.'Process Name')".Trim()
        switch ($e.Id) {
            { $_ -in 1006,1116 } { Add-Finding 'Malware detected' 'High' 'T1204' $e.Time "$threat (severity $($e.'Severity Name'), $($e.'Detection User'))" $e.'Process Name' $e.'Detection User' }
            1015 { Add-Finding 'Defender behaviour detection' 'High' 'T1204' $e.Time $threat }
            1117 { Add-Finding 'Defender remediated threat' 'Medium' 'T1204' $e.Time "$threat -> $($e.'Action Name')" }
            { $_ -in 1118,1119 } { Add-Finding 'Defender FAILED to remediate' 'Critical' 'T1204' $e.Time "$threat -> $($e.'Error Description')" }
            1121 { Add-Finding 'ASR rule blocked activity' 'High' 'T1204' $e.Time "$($e.Path) by $($e.'Process Name') (rule $($e.ID))" $e.'Process Name' }
            1122 { Add-Finding 'ASR rule audit hit' 'Medium' 'T1204' $e.Time "$($e.Path) by $($e.'Process Name') (rule $($e.ID))" $e.'Process Name' }
            5001 { Add-Finding 'Defender real-time protection DISABLED' 'Critical' 'T1562.001' $e.Time 'Real-time protection turned off' }
            { $_ -in 5010,5012 } { Add-Finding 'Defender scanning DISABLED' 'Critical' 'T1562.001' $e.Time "Event $($e.Id)" }
            5007 { $sev = if ("$($e.'New Value')" -match 'Exclusions|Disable') { 'High' } else { 'Medium' }
                   Add-Finding 'Defender configuration changed' $sev 'T1562.001' $e.Time "$($e.'Old Value') -> $($e.'New Value')" }
        }
    }

    # ---------------- PowerShell script blocks ----------------
    $psBad = 'AmsiUtils|amsiInitFailed|AmsiScanBuffer|Invoke-Mimikatz|Invoke-Shellcode|ReflectivePEInjection|VirtualAlloc|WriteProcessMemory|CreateRemoteThread|Net\.Sockets\.TCPClient|PowerSploit|Invoke-Kerberoast|Rubeus|SharpHound|Get-GPPPassword|-bxor\s*0x|\[Reflection\.Assembly\]::Load|System\.Reflection\.Emit'
    foreach ($e in Get-PmmEvents -LogName 'Microsoft-Windows-PowerShell/Operational' -Id 4104 -StartTime $since -MaxEvents 50000) {
        if ($e.Path -match 'ProtectMyMachine|PatchCheck') { continue }
        $txt = "$($e.ScriptBlockText)"
        if ($txt -match $psBad) { Add-Finding 'Malicious PowerShell content' 'Critical' 'T1059.001' $e.Time ("Matched '{0}' in {1}: {2}" -f $Matches[0], $e.Path, $txt.Substring(0, [math]::Min(300, $txt.Length))) }
        elseif ($e.Level -eq 'Warning') { Add-Finding 'Suspicious PowerShell (flagged by PowerShell)' 'High' 'T1059.001' $e.Time ("{0}: {1}" -f $e.Path, $txt.Substring(0, [math]::Min(300, $txt.Length))) }
    }

    # ---------------- Sysmon ----------------
    if ($sysmonSvc) {
        $sm = @(Get-PmmEvents -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 1,3,4,6,8,10,11,13,16,19,20,21,22,25 -StartTime $since)
        foreach ($e in $sm) {
            $img = Get-PmmFileName "$($e.Image)"
            switch ($e.Id) {
                1 {
                    if (Test-Allowed "$($e.CommandLine) $($e.ParentCommandLine)") { break }
                    foreach ($r in $CmdRules) { if ($e.CommandLine -match $r.P) { Add-Finding $r.N $r.S $r.M $e.Time $e.CommandLine $e.Image $e.User } }
                    $parent = Get-PmmFileName "$($e.ParentImage)"
                    if ($parent -in $OfficeApps -and $img -in $ShellChildren) { Add-Finding 'Office app spawned a shell/LOLBin' 'High' 'T1204.002' $e.Time "$parent -> $($e.CommandLine)" $e.Image $e.User }
                    if ($e.Image -match '\\(AppData\\Local\\Temp|Downloads|Users\\Public|ProgramData)\\[^\\]+\.exe$' -and $e.Signature -notmatch 'Microsoft') {
                        Add-Finding 'Execution from user-writable location' 'Medium' 'T1204.002' $e.Time "$($e.Image) (parent $parent, hash $($e.Hashes))" $e.Image $e.User }
                    if ($e.IntegrityLevel -eq 'System' -and $parent -in 'cmd.exe','powershell.exe' -and $e.User -notmatch 'SYSTEM|LOCAL SERVICE|NETWORK SERVICE') {  # service accounts run at System integrity (fix 09-Dec)
                        Add-Finding 'Privilege escalation to SYSTEM from shell' 'High' 'T1068' $e.Time $e.CommandLine $e.Image $e.User }
                }
                3  { if ($img -in $LolBins -and -not (Test-PrivateIp $e.DestinationIp)) { Add-Finding 'LOLBin outbound connection' 'High' 'T1105' $e.Time "$img -> $($e.DestinationIp):$($e.DestinationPort) $($e.DestinationHostname)" $e.Image $e.User } }
                4  { Add-Finding 'Sysmon service state changed' 'High' 'T1562.001' $e.Time "State: $($e.State)" }
                16 { Add-Finding 'Sysmon configuration changed' 'Medium' 'T1562.001' $e.Time "$($e.Configuration) hash $($e.ConfigurationFileHash)" }
                6  { $sev = if ($e.SignatureStatus -ne 'Valid') { 'High' } else { 'Medium' }
                     Add-Finding 'Non-Microsoft driver loaded' $sev 'T1543.003' $e.Time "$($e.ImageLoaded) signer '$($e.Signature)' ($($e.SignatureStatus))" }
                8  { Add-Finding 'Remote thread created (injection)' 'High' 'T1055' $e.Time "$($e.SourceImage) -> $($e.TargetImage)" $e.SourceImage }
                10 { Add-Finding 'LSASS memory access' 'Critical' 'T1003.001' $e.Time "$($e.SourceImage) access $($e.GrantedAccess)" $e.SourceImage $e.SourceUser }
                11 { if ($e.RuleName -match 'PMM-Tamper' -and $e.Image -notmatch 'powershell|pwsh') { Add-Finding 'PMM scripts/config modified' 'Critical' 'T1562' $e.Time "$($e.TargetFilename) by $($e.Image)" $e.Image $e.User }
                     elseif ($e.RuleName -match 'StartupFolder|OfficeStartup') { Add-Finding 'File dropped in autostart location' 'High' 'T1547.001' $e.Time "$($e.TargetFilename) by $($e.Image)" $e.Image $e.User } }
                13 { if ($e.RuleName -match 'T1562|LSA|IFEO|AppInit|Winlogon') { Add-Finding "Sensitive registry change ($($e.RuleName))" 'High' 'T1112' $e.Time "$($e.TargetObject) = $($e.Details) by $($e.Image)" $e.Image $e.User } }
                { $_ -in 19,20,21 } { Add-Finding 'WMI event subscription activity' $(if ($e.Id -eq 20) { 'Critical' } else { 'High' }) 'T1546.003' $e.Time "$($e.Operation) $($e.Name) $($e.Destination) $($e.Query)" }
                22 { $q = "$($e.QueryName)".ToLower()
                     if ($q -match $RiskyDomains) { Add-Finding 'DNS to paste/tunnel/exfil service' 'Medium' 'T1567' $e.Time "$q by $($e.Image)" $e.Image $e.User }
                     elseif ($q -match $BadTlds) { Add-Finding 'DNS to high-risk TLD' 'Medium' 'T1071.004' $e.Time "$q by $($e.Image)" $e.Image $e.User } }
                25 { Add-Finding 'Process tampering (hollowing)' 'High' 'T1055.012' $e.Time "$($e.Image) $($e.Type)" $e.Image $e.User }
            }
        }
    }

    # ---------------- Aggregate, report, alert ----------------
    $agg = $F | Group-Object Rule, Detail | ForEach-Object {
        $first = $_.Group | Sort-Object Time | Select-Object -First 1
        [pscustomobject]@{ Severity = $first.Severity; Rule = $first.Rule; Mitre = $first.Mitre; Count = $_.Count
                           FirstSeen = $first.Time; LastSeen = ($_.Group | Sort-Object Time | Select-Object -Last 1).Time
                           Process = $first.Process; User = $first.User; Detail = $first.Detail }
    } | Sort-Object @{ e = { -(Get-SeverityRank $_.Severity) } }, Rule
    $agg = @($agg)
    foreach ($a in $agg) { Add-PmmFindingCount $run $a.Severity }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $agg | Export-Csv (Join-Path (Get-PmmPath Reports) "LogAnalysis_$stamp.csv") -NoTypeInformation -Encoding UTF8
    $byRule = ($agg | Group-Object Rule | Sort-Object Count -Descending | ForEach-Object { "<li>$($_.Name): $(($_.Group | Measure-Object Count -Sum).Sum)</li>" }) -join ''
    Write-PmmHtmlReport -Title "Daily Log Analysis - last $Hours h" -Path (Join-Path (Get-PmmPath Reports) "LogAnalysis_$stamp.html") -Findings $agg `
        -IntroHtml "<p>Critical: $($run.Critical) | High: $($run.High) | Medium: $($run.Medium) | Events reviewed since $($since.ToString('yyyy-MM-dd HH:mm'))</p><ul>$byRule</ul>"

    if (-not $NoAlerts) {
        foreach ($a in $agg | Where-Object Severity -eq 'Critical' | Select-Object -First 10) {
            Send-PmmAlert -Component $C -Severity Critical -Title $a.Rule -Message "$($a.Detail) (x$($a.Count), $($a.Mitre))"
        }
        $high = @($agg | Where-Object Severity -eq 'High')
        if ($high) { Send-PmmAlert -Component $C -Severity High -Title "$($high.Count) high-severity finding(s) in daily log review" -Message ((($high | Select-Object -First 6) | ForEach-Object { "$($_.Rule) x$($_.Count)" }) -join '; ') }
    }
    Remove-PmmOldFiles -Days $settings.ReportRetentionDays
    Complete-PmmRun -Run $run -Outcome 'Completed' -Summary "Window $Hours h, $($agg.Count) distinct finding(s)."
}
catch { Complete-PmmRun -Run $run -ErrorText (Get-PmmErrorText $_); throw }
