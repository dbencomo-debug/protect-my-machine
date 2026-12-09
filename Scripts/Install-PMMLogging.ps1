#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Protect My Machine - DETECT foundation: installs/updates Sysmon and enables the Windows logging
    the PMM analysis scripts depend on.

.DESCRIPTION
    1. Sysmon     : downloads the latest Sysmon from Microsoft Sysinternals, verifies the Microsoft
                    signature, installs it (or updates its configuration) with the PMM config.
    2. Audit policy: enables the advanced audit subcategories needed for logon, account, process,
                    persistence, policy-change and file-integrity monitoring (and forces subcategory policy).
    3. Process command lines in event 4688.
    4. PowerShell : script block logging (4104), module logging (4103), optional transcription.
    5. Event logs : enables useful operational channels and sets retention sizes.
    6. Verification report of the resulting state.

    A backup of the previous audit policy is saved first so the change can be rolled back:
        auditpol /restore /file:"C:\ProgramData\ProtectMyMachine\Baselines\auditpol-backup-<date>.csv"

.PARAMETER AuditOnly
    Show current vs. desired state only; change nothing.
.PARAMETER SysmonZipPath
    Use a pre-downloaded Sysmon.zip (offline / proxy-restricted machines).
.PARAMETER SysmonConfigPath
    Alternative Sysmon config (e.g. a community config). Defaults to the PMM config.
.PARAMETER EnableTranscription
    Also write full PowerShell transcripts to C:\ProgramData\ProtectMyMachine\Transcripts.
.PARAMETER SkipSysmon
    Configure Windows logging only.

.NOTES
    Audit subcategory names are the en-US names. On a non-English Windows display language,
    run 'auditpol /list /subcategory:* /v' and adjust $AuditSubcategories to the GUIDs shown.
    If your organisation pushes audit policy through Group Policy/Intune, GPO wins at the next refresh:
    agree these settings with the endpoint team so they are applied centrally.
#>
[CmdletBinding()]
param(
    [switch]$AuditOnly,
    [string]$SysmonZipPath,
    [string]$SysmonConfigPath,
    [switch]$EnableTranscription,
    [switch]$SkipSysmon
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PMM.Common.psm1') -Force
Initialize-PmmFolders
$run = Start-PmmRun -Component 'Logging'
$C = 'Logging'

# ---------- Desired state ----------
$AuditSubcategories = [ordered]@{
    # Account logon / logon
    'Credential Validation'             = 'enable,enable'
    'Logon'                             = 'enable,enable'
    'Logoff'                            = 'enable,disable'
    'Account Lockout'                   = 'enable,enable'
    'Special Logon'                     = 'enable,disable'
    'Other Logon/Logoff Events'         = 'enable,enable'
    'Group Membership'                  = 'enable,disable'
    # Account management
    'User Account Management'           = 'enable,enable'
    'Security Group Management'         = 'enable,enable'
    'Other Account Management Events'   = 'enable,enable'
    # Detailed tracking
    'Process Creation'                  = 'enable,disable'
    'Plug and Play Events'              = 'enable,disable'
    # Object access (file integrity SACLs, scheduled tasks, removable media, shares)
    'File System'                       = 'enable,enable'
    'Other Object Access Events'        = 'enable,enable'
    'Removable Storage'                 = 'enable,enable'
    'File Share'                        = 'enable,enable'
    'Detailed File Share'               = 'disable,enable'
    # Policy change
    'Audit Policy Change'               = 'enable,enable'
    'Authentication Policy Change'      = 'enable,disable'
    'MPSSVC Rule-Level Policy Change'   = 'enable,enable'
    # Privilege use
    'Sensitive Privilege Use'           = 'enable,enable'
    # System
    'Security State Change'             = 'enable,enable'
    'Security System Extension'         = 'enable,enable'
    'System Integrity'                  = 'enable,enable'
    'Other System Events'               = 'enable,enable'
}

# Log name -> size in MB (0 = leave size, just enable)
$EventLogs = [ordered]@{
    'Security'                                                   = 1024
    'System'                                                     = 256
    'Application'                                                = 256
    'Microsoft-Windows-Sysmon/Operational'                       = 1024
    'Microsoft-Windows-PowerShell/Operational'                   = 512
    'Windows PowerShell'                                         = 256
    'Microsoft-Windows-Windows Defender/Operational'             = 128
    'Microsoft-Windows-TaskScheduler/Operational'                = 128
    'Microsoft-Windows-DNS-Client/Operational'                   = 128
    'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' = 128
    'Microsoft-Windows-CodeIntegrity/Operational'                = 64
    'Microsoft-Windows-WMI-Activity/Operational'                 = 64
    'Microsoft-Windows-Bits-Client/Operational'                  = 64
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' = 64
    'Microsoft-Windows-BitLocker/BitLocker Management'           = 32
}

$RegSettings = @(
    @{ Path='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name='SCENoApplyLegacyAuditPolicy'; Value=1; Why='Force advanced (subcategory) audit policy' },
    @{ Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name='ProcessCreationIncludeCmdLine_Enabled'; Value=1; Why='Command line in event 4688' },
    @{ Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name='EnableScriptBlockLogging'; Value=1; Why='PowerShell script block logging (4104)' },
    @{ Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'; Name='EnableModuleLogging'; Value=1; Why='PowerShell module logging (4103)' }
)
if ($EnableTranscription) {
    $RegSettings += @{ Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'; Name='EnableTranscripting'; Value=1; Why='PowerShell transcription' }
    $RegSettings += @{ Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'; Name='EnableInvocationHeader'; Value=1; Why='Transcript timestamps' }
    $RegSettings += @{ Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'; Name='OutputDirectory'; Value=(Get-PmmPath Transcripts); Type='String'; Why='Transcript folder' }
}

$report = New-Object System.Collections.Generic.List[object]
function Invoke-Sysmon([string[]]$SysmonArgs) {
    $r = Invoke-PmmNative -FilePath $exe -ArgumentList $SysmonArgs
    $text = ($r.Output | Where-Object { $_ -notmatch '^(System Monitor|Copyright|Sysinternals|By Mark|Using libxml2)' }) -join ' / '
    if ($r.ExitCode -eq -1073740791) { $text += ' [Sysmon crashed (0xC0000409) - usually a configuration rule it cannot handle, or security software blocking it]' }
    Write-PmmLog $C "Sysmon $($SysmonArgs -join ' ') -> exit $($r.ExitCode). $text"
    if ($r.ExitCode -ne 0) { throw "Sysmon $($SysmonArgs -join ' ') failed with exit code $($r.ExitCode): $text" }
}
function Install-SysmonTwoStage {
    # Stage 1: install the service and driver with Sysmon's built-in default configuration.
    # Stage 2: apply the PMM configuration. If stage 2 fails, Sysmon still runs (defaults) and the error
    #          clearly points at the configuration rather than at the installation.
    Invoke-Sysmon @('-accepteula', '-i')
    try { Invoke-Sysmon @('-c', $cfg) }
    catch { throw "Sysmon is installed and running with its DEFAULT configuration, but the PMM configuration was rejected. $($_.Exception.Message)" }
}
function Add-Result($Area, $Item, $Current, $Desired, $Status) {
    $report.Add([pscustomobject]@{ Area = $Area; Item = $Item; Current = $Current; Desired = $Desired; Status = $Status })
}

try {
    # ---------- 1. Sysmon ----------
    if (-not $SkipSysmon) {
        $svc = Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
        # Prefer the config shipped next to this script (newest), then the installed copy.
        $shipped = Join-Path (Split-Path $PSScriptRoot) 'Config\sysmonconfig-pmm.xml'
        $cfg = if ($SysmonConfigPath) { $SysmonConfigPath } elseif (Test-Path $shipped) { $shipped } else { Join-Path (Get-PmmPath Config) 'sysmonconfig-pmm.xml' }
        if (-not (Test-Path $cfg)) { throw "Sysmon config not found: $cfg" }

        if ($AuditOnly) {
            Add-Result 'Sysmon' 'Service' $(if ($svc) { "$($svc.Name) $($svc.Status)" } else { 'Not installed' }) 'Sysmon64 Running' $(if ($svc.Status -eq 'Running') { 'OK' } else { 'CHANGE' })
        } else {
            $work = Join-Path $env:TEMP ("pmm-sysmon-" + [guid]::NewGuid().ToString('N').Substring(0,8))
            New-Item $work -ItemType Directory -Force | Out-Null
            $zip = if ($SysmonZipPath) { $SysmonZipPath } else {
                Write-PmmLog $C 'Downloading Sysmon from download.sysinternals.com ...'
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                $z = Join-Path $work 'Sysmon.zip'
                Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $z -UseBasicParsing
                $z
            }
            Expand-Archive -Path $zip -DestinationPath $work -Force
            $exe = Join-Path $work 'Sysmon64.exe'
            $sig = Get-AuthenticodeSignature $exe
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
                throw "Sysmon64.exe signature check FAILED ($($sig.Status), $($sig.SignerCertificate.Subject)). Aborting."
            }
            $newVer = (Get-Item $exe).VersionInfo.FileVersion
            Write-PmmLog $C "Sysmon package verified (Microsoft signed, version $newVer)."

            # Keep a protected copy of the binary + config for updates/reinstall
            $binDir = Join-Path (Get-PmmPath Config) 'Sysmon'; New-Item $binDir -ItemType Directory -Force | Out-Null
            Copy-Item $exe $binDir -Force
            $installedCfg = Join-Path (Get-PmmPath Config) 'sysmonconfig-pmm.xml'
            if ($cfg -ne $installedCfg) { Copy-Item $cfg $installedCfg -Force; $cfg = $installedCfg }

            if ($svc) {
                $curVer = (Get-Item (Get-CimInstance Win32_Service -Filter "Name='$($svc.Name)'").PathName.Trim('"')).VersionInfo.FileVersion
                if ([version]($newVer -replace '[^\d\.]','') -gt [version]($curVer -replace '[^\d\.]','')) {
                    Write-PmmLog $C "Upgrading Sysmon $curVer -> $newVer (uninstall + reinstall)."
                    Invoke-Sysmon @('-u')
                    Install-SysmonTwoStage
                } else {
                    Write-PmmLog $C "Sysmon $curVer already current - applying configuration."
                    Invoke-Sysmon @('-c', $cfg)
                }
            } else {
                Write-PmmLog $C "Installing Sysmon $newVer."
                Install-SysmonTwoStage
            }
            Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
            $svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
            Add-Result 'Sysmon' 'Service' "$($svc.Name) $($svc.Status)" 'Sysmon64 Running' $(if ($svc.Status -eq 'Running') { 'OK' } else { 'FAILED' })
        }
    }

    # ---------- 2. Audit policy ----------
    $backup = Join-Path (Get-PmmPath Baselines) ("auditpol-backup-{0:yyyyMMdd-HHmmss}.csv" -f (Get-Date))
    if (-not $AuditOnly) { Invoke-PmmNative auditpol.exe @('/backup', "/file:$backup") | Out-Null; Write-PmmLog $C "Audit policy backed up to $backup" }
    $current = @{}
    ((Invoke-PmmNative auditpol.exe @('/get', '/category:*', '/r')).Output | Where-Object { $_ -and $_.Trim() } | ConvertFrom-Csv) | ForEach-Object { $current[$_.Subcategory.Trim()] = $_.'Inclusion Setting' }
    foreach ($sub in $AuditSubcategories.Keys) {
        $s, $f = $AuditSubcategories[$sub] -split ','
        $desired = @(); if ($s -eq 'enable') { $desired += 'Success' }; if ($f -eq 'enable') { $desired += 'Failure' }
        $desiredText = if ($desired) { $desired -join ' and ' } else { 'No Auditing' }
        $cur = $current[$sub]
        $ok  = ($desired | Where-Object { $cur -notmatch $_ }).Count -eq 0
        if (-not $ok -and -not $AuditOnly) {
            $ap = Invoke-PmmNative auditpol.exe @('/set', "/subcategory:$sub", "/success:$s", "/failure:$f")
            if ($ap.ExitCode -ne 0) { Write-PmmLog $C "auditpol failed for '$sub' (non en-US subcategory name?)" Warning; Add-Result 'Audit' $sub $cur $desiredText 'FAILED'; continue }
        }
        Add-Result 'Audit' $sub $cur $desiredText $(if ($ok) { 'OK' } elseif ($AuditOnly) { 'CHANGE' } else { 'APPLIED' })
    }

    # ---------- 3/4. Registry: command line, PowerShell logging ----------
    foreach ($r in $RegSettings) {
        $cur = (Get-ItemProperty -Path $r.Path -Name $r.Name -ErrorAction SilentlyContinue).($r.Name)
        $ok  = [string]$cur -eq [string]$r.Value
        if (-not $ok -and -not $AuditOnly) {
            if (-not (Test-Path $r.Path)) { New-Item -Path $r.Path -Force | Out-Null }
            $type = if ($r.Type) { $r.Type } else { 'DWord' }
            New-ItemProperty -Path $r.Path -Name $r.Name -Value $r.Value -PropertyType $type -Force | Out-Null
        }
        Add-Result 'Registry' $r.Why $cur $r.Value $(if ($ok) { 'OK' } elseif ($AuditOnly) { 'CHANGE' } else { 'APPLIED' })
    }
    if (-not $AuditOnly) {
        $mn = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames'
        if (-not (Test-Path $mn)) { New-Item $mn -Force | Out-Null }
        New-ItemProperty -Path $mn -Name '*' -Value '*' -PropertyType String -Force | Out-Null
        if ($EnableTranscription) {
            $t = Get-PmmPath Transcripts; New-Item $t -ItemType Directory -Force | Out-Null
            # Users may write transcripts but not read or alter others'; admins/SYSTEM full control
            Invoke-PmmNative icacls.exe @($t, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(CI)(WD,AD)', '*S-1-3-0:(OI)(CI)(IO)F', '/Q') | Out-Null
        }
    }

    # ---------- 5. Event log channels and sizes ----------
    foreach ($log in $EventLogs.Keys) {
        $gl = Invoke-PmmNative wevtutil.exe @('gl', $log)
        $info = $gl.Output
        if ($gl.ExitCode -ne 0) { Add-Result 'EventLog' $log 'Not present' "Enabled, $($EventLogs[$log]) MB" 'SKIPPED'; continue }
        $enabled = ($info | Select-String '^enabled:\s*(\w+)').Matches.Groups[1].Value
        $maxMB   = [math]::Round([int64](($info | Select-String '^\s*maxSize:\s*(\d+)').Matches.Groups[1].Value) / 1MB)
        $want    = $EventLogs[$log]
        $ok = ($enabled -eq 'true') -and ($maxMB -ge $want)
        if (-not $ok -and -not $AuditOnly) {
            Invoke-PmmNative wevtutil.exe @('sl', $log, '/e:true', "/ms:$([int64]$want * 1MB)") | Out-Null
        }
        Add-Result 'EventLog' $log "enabled=$enabled, $maxMB MB" "enabled, >= $want MB" $(if ($ok) { 'OK' } elseif ($AuditOnly) { 'CHANGE' } else { 'APPLIED' })
    }

    # ---------- 6. Report ----------
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $csv = Join-Path (Get-PmmPath Reports) "LoggingConfig_$stamp.csv"
    $report | Export-Csv $csv -NoTypeInformation -Encoding UTF8
    $report | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
    $failed  = @($report | Where-Object Status -eq 'FAILED').Count
    $changed = @($report | Where-Object Status -in 'APPLIED','CHANGE').Count
    $run.Findings = $failed; $run.High = $failed
    $summary = "$changed setting(s) $(if ($AuditOnly) { 'would change' } else { 'applied' }), $failed failed. Report: $csv"
    Write-Host $summary -ForegroundColor $(if ($failed) { 'Yellow' } else { 'Green' })
    Complete-PmmRun -Run $run -Outcome $(if ($failed) { 'CompletedWithErrors' } elseif ($AuditOnly) { 'AuditOnly' } else { 'Applied' }) -Summary $summary
}
catch {
    $errText = Get-PmmErrorText $_
    Write-Host "Logging setup FAILED: $errText" -ForegroundColor Red
    Complete-PmmRun -Run $run -ErrorText $errText
    Send-PmmAlert -Component $C -Severity High -Title 'Logging setup failed' -Message $errText
    throw
}
