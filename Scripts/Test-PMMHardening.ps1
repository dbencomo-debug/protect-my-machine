#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Protect My Machine - PROTECT: daily security-configuration audit (report only, changes nothing).

.DESCRIPTION
    Checks the machine against a hardening baseline derived from the Microsoft Security Baseline
    and CIS Benchmark for Windows 10/11 (the controls with the highest attack-reduction value).
    Every check returns Pass / Fail / Warn with a severity and a remediation hint.
    Compares with the previous run and alerts on any REGRESSION (a control that was passing and now fails),
    because a control silently switched off is a classic sign of tampering.
    Reports: Reports\Hardening_*.html/.csv   State: Baselines\Hardening\last.json

    No auto-remediation by design: in a regulated bank environment changes should go through
    change management / Intune policy. Use the 'Fix' column as the remediation guide.
#>
[CmdletBinding()]
param([switch]$NoAlerts)

$ErrorActionPreference = 'Continue'
Import-Module (Join-Path $PSScriptRoot 'PMM.Common.psm1') -Force
$C = 'Hardening'
$run = Start-PmmRun -Component $C
$stateDir = Join-Path (Get-PmmPath Baselines) 'Hardening'; New-Item $stateDir -ItemType Directory -Force | Out-Null
$results = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param([string]$Id, [string]$Area, [string]$Control, [string]$Severity, $Pass, [string]$Actual, [string]$Fix, [switch]$WarnOnly)
    $status = if ($Pass -eq $true) { 'Pass' } elseif ($Pass -eq $null) { 'Unknown' } elseif ($WarnOnly) { 'Warn' } else { 'Fail' }
    $results.Add([pscustomobject]@{ Id = $Id; Status = $status; Severity = $Severity; Area = $Area; Control = $Control; Actual = $Actual; Fix = $Fix })
}
function RegVal($Path, $Name) { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue).$Name }

# ---------------- Encryption & platform ----------------
$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
Add-Check 'P-01' 'Encryption' 'BitLocker protection ON for OS drive' 'Critical' ($bl.ProtectionStatus -eq 'On') "$($bl.VolumeStatus) / $($bl.ProtectionStatus) / $($bl.EncryptionMethod)" 'Enable BitLocker (XTS-AES 256) via Intune or manage-bde -on C:'
Add-Check 'P-02' 'Encryption' 'BitLocker recovery password protector exists' 'High' ([bool]($bl.KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword')) (($bl.KeyProtector.KeyProtectorType) -join ',') 'manage-bde -protectors -add C: -RecoveryPassword ; escrow to Entra ID'
$sb = try { Confirm-SecureBootUEFI } catch { $null }
Add-Check 'P-03' 'Platform' 'UEFI Secure Boot enabled' 'High' $sb "$sb" 'Enable Secure Boot in UEFI firmware'
$tpm = Get-Tpm -ErrorAction SilentlyContinue
Add-Check 'P-04' 'Platform' 'TPM present and ready' 'High' ($tpm.TpmReady -eq $true) "Present=$($tpm.TpmPresent) Ready=$($tpm.TpmReady)" 'Enable/clear TPM in firmware'
$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
Add-Check 'P-05' 'Credentials' 'Credential Guard running' 'High' ($dg.SecurityServicesRunning -contains 1) "Running=$($dg.SecurityServicesRunning -join ',')" 'Enable Virtualization Based Security + Credential Guard (Intune / GPO)'
Add-Check 'P-06' 'Platform' 'Memory integrity (HVCI) running' 'Medium' ($dg.SecurityServicesRunning -contains 2) "Running=$($dg.SecurityServicesRunning -join ',')" 'Windows Security > Device security > Core isolation > Memory integrity'
Add-Check 'P-07' 'Credentials' 'LSA protection (RunAsPPL)' 'High' ((RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL') -in 1,2) "RunAsPPL=$(RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL')" 'Set HKLM\SYSTEM\CurrentControlSet\Control\Lsa RunAsPPL=1 (reboot)'
Add-Check 'P-08' 'Credentials' 'WDigest plaintext credential caching disabled' 'High' ((RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential') -ne 1) "UseLogonCredential=$(RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential')" 'Set UseLogonCredential=0'

# ---------------- Microsoft Defender ----------------
$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
$pref = Get-MpPreference -ErrorAction SilentlyContinue
if ($mp) {
    Add-Check 'P-10' 'Defender' 'Real-time protection ON' 'Critical' $mp.RealTimeProtectionEnabled "$($mp.RealTimeProtectionEnabled)" 'Turn on real-time protection; investigate why it was off'
    Add-Check 'P-11' 'Defender' 'Behavior monitoring ON' 'High' $mp.BehaviorMonitorEnabled "$($mp.BehaviorMonitorEnabled)" 'Set-MpPreference -DisableBehaviorMonitoring $false'
    Add-Check 'P-12' 'Defender' 'Tamper protection ON' 'High' $mp.IsTamperProtected "$($mp.IsTamperProtected)" 'Enable tamper protection (Intune / Windows Security)'
    Add-Check 'P-13' 'Defender' 'Antivirus running in Normal mode' 'High' ($mp.AMRunningMode -eq 'Normal') "$($mp.AMRunningMode)" 'Defender is passive/disabled - confirm another EDR/AV is active'
    Add-Check 'P-14' 'Defender' 'Signatures less than 2 days old' 'High' ($mp.AntivirusSignatureAge -le 1) "$($mp.AntivirusSignatureAge) day(s)" 'Update-MpSignature'
    Add-Check 'P-15' 'Defender' 'Cloud-delivered protection ON' 'Medium' ($pref.MAPSReporting -ne 0) "MAPSReporting=$($pref.MAPSReporting)" 'Set-MpPreference -MAPSReporting Advanced'
    Add-Check 'P-16' 'Defender' 'PUA protection ON' 'Medium' ($pref.PUAProtection -eq 1) "PUAProtection=$($pref.PUAProtection)" 'Set-MpPreference -PUAProtection Enabled'
    Add-Check 'P-17' 'Defender' 'Network protection ON (block)' 'Medium' ($pref.EnableNetworkProtection -eq 1) "EnableNetworkProtection=$($pref.EnableNetworkProtection)" 'Set-MpPreference -EnableNetworkProtection Enabled'
    $excl = @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension) | Where-Object { $_ -and $_ -notmatch 'N/A: Must be' }
    Add-Check 'P-18' 'Defender' 'No antivirus exclusions (or all reviewed)' 'High' ($excl.Count -eq 0) ($excl -join '; ') 'Review every exclusion - attackers add exclusions to hide tools' -WarnOnly
    $asrWanted = @{
        '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Block credential stealing from LSASS'
        'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Block Office apps creating child processes'
        '3b576869-a4ec-4529-8536-b80a7769e899' = 'Block Office apps creating executable content'
        '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 'Block Office apps injecting into other processes'
        'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'Block executable content from email and webmail'
        '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Block execution of potentially obfuscated scripts'
        'd3e037e1-3eb8-44c8-a917-57927947596d' = 'Block JavaScript/VBScript launching downloaded executables'
        '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Block Win32 API calls from Office macros'
        'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Block persistence through WMI event subscription'
        '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Block abuse of exploited vulnerable signed drivers'
        'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Block untrusted and unsigned processes that run from USB'
        'c1db55ab-c21a-4637-bb3f-a12568109d35' = 'Use advanced protection against ransomware'
    }
    $ids = @($pref.AttackSurfaceReductionRules_Ids); $acts = @($pref.AttackSurfaceReductionRules_Actions)
    $i = 0
    foreach ($g in $asrWanted.Keys) {
        $i++
        $idx = [array]::IndexOf(($ids | ForEach-Object { "$_".ToLower() }), $g)
        $act = if ($idx -ge 0) { $acts[$idx] } else { $null }
        $actText = switch ($act) { 1 { 'Block' } 2 { 'Audit' } 6 { 'Warn' } 0 { 'Disabled' } default { 'Not configured' } }
        Add-Check ('P-2{0:D2}' -f $i) 'ASR' $asrWanted[$g] 'Medium' ($act -eq 1) $actText "Set-MpPreference/Intune ASR rule $g = Block (start in Audit for 2 weeks)" -WarnOnly:($act -in 2,6)
    }
} else {
    Add-Check 'P-10' 'Defender' 'Defender status readable' 'High' $null 'Get-MpComputerStatus unavailable' 'Confirm the installed AV/EDR is healthy'
}

# ---------------- Network ----------------
foreach ($p in Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
    Add-Check "P-4$(@{Domain="D";Private="R";Public="U"}[[string]$p.Name])" 'Network' "Firewall $($p.Name) profile ON, inbound blocked by default" 'High' ($p.Enabled -and $p.DefaultInboundAction -ne 'Allow') "Enabled=$($p.Enabled) Inbound=$($p.DefaultInboundAction)" "Set-NetFirewallProfile -Name $($p.Name) -Enabled True -DefaultInboundAction Block"
}
$smb1 = (Get-SmbServerConfiguration -ErrorAction SilentlyContinue).EnableSMB1Protocol
Add-Check 'P-50' 'Network' 'SMBv1 server disabled' 'High' ($smb1 -eq $false) "EnableSMB1Protocol=$smb1" 'Set-SmbServerConfiguration -EnableSMB1Protocol $false; remove SMB1 feature'
$llmnr = RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
Add-Check 'P-51' 'Network' 'LLMNR disabled (credential relay risk)' 'Medium' ($llmnr -eq 0) "EnableMulticast=$llmnr" 'GPO: Turn off multicast name resolution = Enabled'
$rdp = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$nla = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
Add-Check 'P-52' 'Network' 'Remote Desktop disabled, or NLA enforced' 'High' (($rdp -eq 1) -or ($nla -eq 1)) "fDenyTSConnections=$rdp NLA=$nla" 'Disable RDP if unused; otherwise require NLA'
$winrm = Get-Service WinRM -ErrorAction SilentlyContinue
Add-Check 'P-53' 'Network' 'WinRM not running (unless required)' 'Low' ($winrm.Status -ne 'Running') "$($winrm.Status)" 'Stop/disable WinRM if not needed for management' -WarnOnly

# ---------------- Accounts & privilege ----------------
$uac = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
$cpba = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin'
Add-Check 'P-60' 'Privilege' 'UAC enabled' 'Critical' ($uac -eq 1) "EnableLUA=$uac" 'Set EnableLUA=1'
Add-Check 'P-61' 'Privilege' 'UAC asks admins to consent to every elevation (baseline value 2)' 'Medium' ($cpba -in 1,2) "ConsentPromptBehaviorAdmin=$cpba (5 = Windows default: consent only for non-Windows programs)" 'Set ConsentPromptBehaviorAdmin=2 via Intune/GPO (Microsoft security baseline)' -WarnOnly:($cpba -eq 5)
$admins = @(try { Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop } catch { @() })
# Do not count the disabled / LAPS-managed built-in Administrator; Entra role SIDs (S-1-12-1-...) are shown separately
$builtinSid = (Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' -and -not $_.Enabled }).SID.Value
$countedAdmins = @($admins | Where-Object { $_.SID.Value -ne $builtinSid })
$entraRoles = @($countedAdmins | Where-Object { $_.SID.Value -like 'S-1-12-1-*' -and $_.Name -notlike '*\*' })
Add-Check 'P-62' 'Privilege' 'Local Administrators group has 3 or fewer members' 'Medium' ($countedAdmins.Count -le 3) ("$(($countedAdmins.Name) -join '; ') (Entra role groups: $($entraRoles.Count))") 'Remove unnecessary admins; the S-1-12-1 entries are usually the Entra Global Administrator and Device Administrator roles' -WarnOnly
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$daily = Get-CimInstance Win32_ComputerSystem | Select-Object -ExpandProperty UserName
$dailyIsAdmin = $admins.Name -contains $daily
Add-Check 'P-63' 'Privilege' 'Daily interactive account is not a local admin' 'High' (-not $dailyIsAdmin) "Signed-in: $daily, admin=$dailyIsAdmin" 'Use a standard account day-to-day and a separate admin account / EPM elevation' -WarnOnly
$builtin = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' }
Add-Check 'P-64' 'Privilege' 'Built-in Administrator disabled (or LAPS-managed)' 'Medium' (-not $builtin.Enabled) "Enabled=$($builtin.Enabled)" 'Disable built-in Administrator or manage it with Windows LAPS'
$guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
Add-Check 'P-65' 'Privilege' 'Guest account disabled' 'High' (-not $guest.Enabled) "Enabled=$($guest.Enabled)" 'Disable-LocalUser Guest'
$laps = (RegVal 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' 'BackupDirectory'), (RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' 'BackupDirectory') | Where-Object { $_ }
Add-Check 'P-66' 'Privilege' 'Windows LAPS policy configured' 'Medium' ([bool]$laps) "BackupDirectory=$($laps -join ',')" 'Configure Windows LAPS (Intune Account protection policy)' -WarnOnly

# ---------------- Attack surface ----------------
$ps2 = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorAction SilentlyContinue
Add-Check 'P-70' 'AttackSurface' 'PowerShell 2.0 removed (logging bypass)' 'High' ($ps2.State -ne 'Enabled') "$($ps2.State)" 'Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root'
$autorun = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
Add-Check 'P-71' 'AttackSurface' 'AutoRun disabled for all drives' 'Medium' ($autorun -eq 255) "NoDriveTypeAutoRun=$autorun" 'Set NoDriveTypeAutoRun=255'
$wsh = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled'
Add-Check 'P-72' 'AttackSurface' 'Windows Script Host disabled (if not needed)' 'Low' ($wsh -eq 0) "Enabled=$wsh" 'Set HKLM\...\Windows Script Host\Settings Enabled=0 after testing' -WarnOnly
$lock = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs'
# Intune DeviceLock policy and the screen-saver GPO are equivalent ways to enforce the lock
$mdmLock = RegVal 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\DeviceLock' 'MaxInactivityTimeDeviceLock'
$ssSecure = RegVal 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop' 'ScreenSaverIsSecure'
$ssTimeout = RegVal 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop' 'ScreenSaveTimeOut'
$lockOk = ($lock -and $lock -le 900) -or ($mdmLock -and $mdmLock -le 15) -or (($ssSecure -eq '1') -and $ssTimeout -and [int]$ssTimeout -le 900)
Add-Check 'P-73' 'AttackSurface' 'Screen locks after 15 minutes or less' 'Medium' $lockOk "InactivityTimeoutSecs=$lock; Intune MaxInactivityTimeDeviceLock=$mdmLock min; ScreenSaver secure=$ssSecure timeout=$ssTimeout s" 'Set InactivityTimeoutSecs=900 (Intune: Local Policies Security Options > Interactive logon machine inactivity limit)'
# Group Policy path first, then the Cloud Policy service path (config.office.com)
$macro = RegVal 'HKCU:\Software\Policies\Microsoft\Office\16.0\Word\Security' 'blockcontentexecutionfrominternet'
if ($macro -ne 1) { $macro = RegVal 'HKCU:\Software\Policies\Microsoft\Cloud\Office\16.0\Word\Security' 'blockcontentexecutionfrominternet' }
Add-Check 'P-74' 'AttackSurface' 'Office blocks macros from the internet' 'Medium' ($macro -eq 1) "Word blockcontentexecutionfrominternet=$macro" 'Office policy: Block macros from running in Office files from the Internet' -WarnOnly
$appctl = Get-Service AppIDSvc -ErrorAction SilentlyContinue
$wdac = Test-Path "$env:SystemRoot\System32\CodeIntegrity\CiPolicies\Active\*.cip"
Add-Check 'P-75' 'AttackSurface' 'Application control (WDAC/AppLocker) in place' 'Medium' ($wdac -or $appctl.Status -eq 'Running') "WDAC policies=$wdac AppIDSvc=$($appctl.Status)" 'Plan WDAC in audit mode (Smart App Control / managed installer)' -WarnOnly

# ---------------- Logging / patching (ties to DETECT) ----------------
$sysmon = Get-Service Sysmon64 -ErrorAction SilentlyContinue
Add-Check 'P-80' 'Logging' 'Sysmon running' 'High' ($sysmon.Status -eq 'Running') "$($sysmon.Status)" 'Run Install-PMMLogging.ps1'
Add-Check 'P-81' 'Logging' 'PowerShell script block logging enabled' 'High' ((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging') -eq 1) '' 'Run Install-PMMLogging.ps1'
$secLog = Get-WinEvent -ListLog Security -ErrorAction SilentlyContinue
Add-Check 'P-82' 'Logging' 'Security log at least 512 MB' 'Medium' ($secLog.MaximumSizeInBytes -ge 512MB) "$([math]::Round($secLog.MaximumSizeInBytes/1MB)) MB" 'Run Install-PMMLogging.ps1'
$lastHotfix = Get-HotFix -ErrorAction SilentlyContinue | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
$age = if ($lastHotfix) { ((Get-Date) - $lastHotfix.InstalledOn).Days } else { 999 }
Add-Check 'P-83' 'Patching' 'Windows update installed in the last 35 days' 'High' ($age -le 35) "Last: $($lastHotfix.HotFixID) $age day(s) ago" 'Run Invoke-DailyPatchCheck.ps1'
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
Add-Check 'P-84' 'Patching' 'No pending reboot (patches fully applied)' 'Medium' (-not $pending) "RebootPending=$pending" 'Restart to finish installing updates' -WarnOnly

# ---------------- Score, regression detection, report ----------------
$weights = @{ Critical = 10; High = 5; Medium = 2; Low = 1 }
$scored  = $results | Where-Object Status -ne 'Unknown'
$max     = ($scored | ForEach-Object { $weights[$_.Severity] } | Measure-Object -Sum).Sum
$got     = ($scored | Where-Object Status -eq 'Pass' | ForEach-Object { $weights[$_.Severity] } | Measure-Object -Sum).Sum
$score   = if ($max) { [math]::Round(100 * $got / $max) } else { 0 }

$lastFile = Join-Path $stateDir 'last.json'
$prev = Read-PmmJson $lastFile
$regressions = @()
if ($prev) {
    $prevMap = @{}; foreach ($p in $prev.Results) { $prevMap[$p.Id] = $p.Status }
    $regressions = @($results | Where-Object { $prevMap[$_.Id] -eq 'Pass' -and $_.Status -in 'Fail','Warn' })
}
Save-PmmJson -Object @{ Timestamp = (Get-Date).ToString('s'); Score = $score; Results = $results } -Path $lastFile
Add-Content -Path (Join-Path $stateDir 'score-history.csv') -Value ("{0:yyyy-MM-dd HH:mm},{1}" -f (Get-Date), $score)

$failed = @($results | Where-Object Status -eq 'Fail')
foreach ($f in $failed) { Add-PmmFindingCount $run $f.Severity }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$results | Export-Csv (Join-Path (Get-PmmPath Reports) "Hardening_$stamp.csv") -NoTypeInformation -Encoding UTF8
$sorted = $results | Sort-Object @{ e = { @{ Fail = 0; Warn = 1; Unknown = 2; Pass = 3 }[$_.Status] } }, @{ e = { -(Get-SeverityRank $_.Severity) } }
Write-PmmHtmlReport -Title "Hardening Baseline - score $score/100" -Path (Join-Path (Get-PmmPath Reports) "Hardening_$stamp.html") -Findings $sorted `
    -IntroHtml "<p>Pass: $(@($results | ? Status -eq 'Pass').Count) | Fail: $($failed.Count) | Warn: $(@($results | ? Status -eq 'Warn').Count) | Regressions since last run: $($regressions.Count)</p>"

if (-not $NoAlerts) {
    foreach ($r in $regressions) {
        $sev = if ($r.Severity -eq 'Critical' -or $r.Area -in 'Defender','Logging') { 'Critical' } else { 'High' }
        Send-PmmAlert -Component $C -Severity $sev -Title "Security control REGRESSED: $($r.Control)" -Message "Was passing, now $($r.Status). Current: $($r.Actual). Possible tampering - verify. Fix: $($r.Fix)"
    }
    $critFails = @($failed | Where-Object Severity -eq 'Critical')
    if ($critFails) { Send-PmmAlert -Component $C -Severity Critical -Title "$($critFails.Count) critical control(s) failing" -Message (($critFails.Control) -join '; ') }
}
Complete-PmmRun -Run $run -Outcome 'Completed' -Summary "Score $score/100, failed $($failed.Count), regressions $($regressions.Count)"
