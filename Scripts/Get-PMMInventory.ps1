#Requires -Version 5.1
<#
.SYNOPSIS
    Protect My Machine - IDENTIFY: daily asset and attack-surface inventory with change detection.

.DESCRIPTION
    Takes a snapshot of: OS/hardware/firmware security, installed software (machine + user),
    available application updates (winget), local accounts and Administrators members,
    listening ports with owning process, network shares, non-Microsoft services and scheduled tasks,
    and browser extensions (Edge/Chrome).
    Compares with the previous snapshot and reports what changed. Raises alerts for:
      - new member of the local Administrators group (Critical)
      - new local account or newly listening port (High)
      - new software / browser extension (Medium)
    Snapshots: Baselines\Inventory\inventory_yyyyMMdd-HHmmss.json   Report: Reports\Inventory_*.html
#>
[CmdletBinding()]
param([switch]$NoAlerts)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PMM.Common.psm1') -Force
$C = 'Inventory'
$run = Start-PmmRun -Component $C
$dir = Join-Path (Get-PmmPath Baselines) 'Inventory'
New-Item $dir -ItemType Directory -Force | Out-Null

function Get-InstalledSoftware {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    Get-ItemProperty $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName } |
        ForEach-Object { [pscustomobject]@{
            Key = "$($_.DisplayName)|$($_.Publisher)"; Name = $_.DisplayName; Version = $_.DisplayVersion
            Publisher = $_.Publisher; InstallDate = $_.InstallDate
            Scope = if ($_.PSPath -like '*HKEY_CURRENT_USER*') { 'User' } else { 'Machine' } } } |
        Sort-Object Key -Unique
}

function Get-WingetUpgrades {
    $wg = Get-Command winget.exe -ErrorAction SilentlyContinue
    if (-not $wg) { return @() }
    $out = (Invoke-PmmNative winget.exe @('upgrade', '--include-unknown', '--accept-source-agreements', '--disable-interactivity')).Output
    $hdr = $out | Select-String -Pattern '^Name\s+Id\s+Version\s+Available' | Select-Object -First 1
    if (-not $hdr) { return @() }
    $h = $hdr.Line; $iId = $h.IndexOf('Id'); $iVer = $h.IndexOf('Version'); $iAv = $h.IndexOf('Available'); $iSrc = $h.IndexOf('Source')
    $out | Select-Object -Skip ($hdr.LineNumber + 1) | Where-Object { $_.Length -gt $iAv -and $_ -notmatch 'upgrades available|^-+$' } | ForEach-Object {
        [pscustomobject]@{
            Name = $_.Substring(0, $iId).Trim(); Id = $_.Substring($iId, $iVer - $iId).Trim()
            Version = $_.Substring($iVer, $iAv - $iVer).Trim()
            Available = if ($iSrc -gt 0 -and $_.Length -gt $iSrc) { $_.Substring($iAv, $iSrc - $iAv).Trim() } else { $_.Substring($iAv).Trim() }
        }
    }
}

function Get-BrowserExtensions {
    $roots = @{ Edge = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"; Chrome = "$env:LOCALAPPDATA\Google\Chrome\User Data" }
    foreach ($b in $roots.Keys) {
        if (-not (Test-Path $roots[$b])) { continue }
        Get-ChildItem $roots[$b] -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' } | ForEach-Object {
            $profile = $_.Name
            Get-ChildItem (Join-Path $_.FullName 'Extensions') -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $m = Get-ChildItem $_.FullName -Recurse -Filter manifest.json -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($m) {
                    $j = Get-Content $m.FullName -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue
                    $name = if ($j.name -and $j.name -notlike '__MSG_*') { $j.name } else { $_.Name }
                    [pscustomobject]@{ Key = "$b|$profile|$($_.Name)"; Browser = $b; Profile = $profile; Id = $_.Name; Name = $name
                                       Version = $j.version; Permissions = (@($j.permissions) + @($j.host_permissions) | Where-Object { $_ -is [string] }) -join ' ' }
                }
            }
        }
    }
}

try {
    $os  = Get-CimInstance Win32_OperatingSystem
    $cs  = Get-CimInstance Win32_ComputerSystem
    $bios= Get-CimInstance Win32_BIOS
    $tpm = try { Get-Tpm } catch { $null }
    $sb  = try { Confirm-SecureBootUEFI } catch { 'Unsupported/Unknown' }

    $admins = try {
        Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { [pscustomobject]@{ Key = $_.SID.Value; Name = $_.Name; Type = $_.ObjectClass; Source = $_.PrincipalSource } }
    } catch {
        # Fallback when Get-LocalGroupMember fails on orphaned/Entra SIDs
        $g = [ADSI]"WinNT://./$((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[1]),group"
        $g.Invoke('Members') | ForEach-Object { $n = $_.GetType().InvokeMember('AdsPath','GetProperty',$null,$_,$null); [pscustomobject]@{ Key = $n; Name = $n; Type = ''; Source = '' } }
    }

    $listening = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
        $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        [pscustomobject]@{ Key = "TCP|$($_.LocalPort)|$($p.ProcessName)"; Protocol = 'TCP'; Address = $_.LocalAddress; Port = $_.LocalPort; Process = $p.ProcessName; Path = $p.Path }
    }
    $listening += Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object LocalAddress -in '0.0.0.0','::' | ForEach-Object {
        $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        [pscustomobject]@{ Key = "UDP|$($_.LocalPort)|$($p.ProcessName)"; Protocol = 'UDP'; Address = $_.LocalAddress; Port = $_.LocalPort; Process = $p.ProcessName; Path = $p.Path }
    }
    $listening = $listening | Where-Object { $_.Port -lt 49152 } | Sort-Object Key -Unique   # ignore ephemeral range

    $services = Get-CimInstance Win32_Service | ForEach-Object {
        $path = Resolve-PmmCommandPath $_.PathName
        [pscustomobject]@{ Key = $_.Name; Name = $_.Name; DisplayName = $_.DisplayName; StartMode = $_.StartMode; State = $_.State
                           Account = $_.StartName; Path = $_.PathName; Signer = (Get-PmmFileSigner $path) }
    } | Where-Object { $_.Signer -notmatch '^Microsoft' }

    # SoftLanding = Windows tips/notifications, created and removed by Windows itself (not a security change)
    $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.TaskPath -notlike '\SoftLanding\*' } | ForEach-Object {
        $a = $_.Actions | Select-Object -First 1
        [pscustomobject]@{ Key = "$($_.TaskPath)$($_.TaskName)"; Task = "$($_.TaskPath)$($_.TaskName)"; State = [string]$_.State
                           RunAs = $_.Principal.UserId; Action = "$($a.Execute) $($a.Arguments)".Trim() }
    }

    $snapshot = [ordered]@{
        Timestamp = (Get-Date).ToString('s'); Computer = $env:COMPUTERNAME
        System = [ordered]@{
            OS = $os.Caption; Version = $os.Version; Build = "$($os.BuildNumber).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)"
            LastBoot = $os.LastBootUpTime.ToString('s'); Manufacturer = $cs.Manufacturer; Model = $cs.Model
            BIOS = "$($bios.SMBIOSBIOSVersion) ($($bios.ReleaseDate))"; Serial = $bios.SerialNumber
            TPMPresent = $tpm.TpmPresent; TPMReady = $tpm.TpmReady; SecureBoot = $sb
            DomainJoined = $cs.PartOfDomain; Domain = $cs.Domain
        }
        Software           = @(Get-InstalledSoftware)
        AvailableUpdates   = @(Get-WingetUpgrades)
        LocalUsers         = @(Get-LocalUser | ForEach-Object { [pscustomobject]@{ Key = $_.SID.Value; Name = $_.Name; Enabled = $_.Enabled; LastLogon = "$($_.LastLogon)"; PasswordLastSet = "$($_.PasswordLastSet)" } })
        Administrators     = @($admins)
        ListeningPorts     = @($listening)
        Shares             = @(Get-SmbShare -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Key = $_.Name; Name = $_.Name; Path = $_.Path; Special = $_.Special } })
        NonMicrosoftServices = @($services)
        NonMicrosoftTasks  = @($tasks)
        BrowserExtensions  = @(Get-BrowserExtensions)
    }

    $prevFile = Get-ChildItem $dir -Filter 'inventory_*.json' | Sort-Object Name -Descending | Select-Object -First 1
    $file = Join-Path $dir ("inventory_{0:yyyyMMdd-HHmmss}.json" -f (Get-Date))
    Save-PmmJson -Object $snapshot -Path $file

    $findings = New-Object System.Collections.Generic.List[object]
    if ($prevFile) {
        $prev = Read-PmmJson $prevFile.FullName
        $rules = @(
            @{ Section = 'Administrators';       Props = @();                         Added = 'Critical'; Removed = 'Medium' },
            @{ Section = 'LocalUsers';           Props = @('Enabled');                Added = 'High';     Removed = 'Medium' },
            @{ Section = 'ListeningPorts';       Props = @('Path');                   Added = 'High';     Removed = 'Info' },
            @{ Section = 'Shares';               Props = @('Path');                   Added = 'High';     Removed = 'Info' },
            @{ Section = 'NonMicrosoftServices'; Props = @('Path','StartMode','Account'); Added = 'High'; Removed = 'Info' },
            @{ Section = 'NonMicrosoftTasks';    Props = @('Action','RunAs');         Added = 'High';     Removed = 'Info' },
            @{ Section = 'Software';             Props = @('Version');                Added = 'Medium';   Removed = 'Info' },
            @{ Section = 'BrowserExtensions';    Props = @('Version','Permissions');  Added = 'Medium';   Removed = 'Info' }
        )
        foreach ($r in $rules) {
            foreach ($d in (Compare-PmmSnapshot -Reference $prev.($r.Section) -Current $snapshot[$r.Section] -Key 'Key' -Properties $r.Props)) {
                $sev = switch ($d.Change) { 'Added' { $r.Added } 'Removed' { $r.Removed } default { if ($r.Section -in 'NonMicrosoftServices','NonMicrosoftTasks','ListeningPorts') { 'High' } else { 'Info' } } }
                $findings.Add([pscustomobject]@{ Severity = $sev; Area = $r.Section; Change = $d.Change; Item = $d.Key; Detail = $d.Detail })
            }
        }
        foreach ($p in 'SecureBoot','TPMReady','Build','BIOS') {
            if ([string]$prev.System.$p -ne [string]$snapshot.System[$p]) {
                $sev = if ($p -in 'SecureBoot','TPMReady') { 'Critical' } else { 'Info' }
                $findings.Add([pscustomobject]@{ Severity = $sev; Area = 'System'; Change = 'Changed'; Item = $p; Detail = "'$($prev.System.$p)' -> '$($snapshot.System[$p])'" })
            }
        }
    } else {
        $findings.Add([pscustomobject]@{ Severity = 'Info'; Area = 'Baseline'; Change = 'Created'; Item = 'First inventory'; Detail = $file })
    }
    foreach ($u in $snapshot.AvailableUpdates) {
        $findings.Add([pscustomobject]@{ Severity = 'Medium'; Area = 'AppUpdate'; Change = 'Available'; Item = $u.Name; Detail = "$($u.Version) -> $($u.Available) ($($u.Id))" })
    }

    foreach ($f in $findings) { if ($f.Severity -ne 'Info') { Add-PmmFindingCount $run $f.Severity } }
    $html = Join-Path (Get-PmmPath Reports) ("Inventory_{0:yyyyMMdd-HHmmss}.html" -f (Get-Date))
    $intro = "<p>Software: $($snapshot.Software.Count) | Admins: $($snapshot.Administrators.Count) | Listening ports: $($snapshot.ListeningPorts.Count) | App updates available: $($snapshot.AvailableUpdates.Count) | Secure Boot: $($snapshot.System.SecureBoot) | TPM ready: $($snapshot.System.TPMReady)</p>"
    Write-PmmHtmlReport -Title 'Asset & Attack Surface Inventory' -Path $html -Findings ($findings | Sort-Object { -(Get-SeverityRank $_.Severity) }) -IntroHtml $intro

    if (-not $NoAlerts) {
        foreach ($f in $findings | Where-Object Severity -in 'Critical','High') {
            Send-PmmAlert -Component $C -Severity $f.Severity -Title "$($f.Area): $($f.Change)" -Message "$($f.Item) $($f.Detail)"
        }
    }
    # keep the last 60 snapshots
    Get-ChildItem $dir -Filter 'inventory_*.json' | Sort-Object Name -Descending | Select-Object -Skip 60 | Remove-Item -Force
    Complete-PmmRun -Run $run -Outcome 'Completed' -Summary "Changes: $($findings.Count). App updates: $($snapshot.AvailableUpdates.Count). Report: $html"
}
catch { Complete-PmmRun -Run $run -ErrorText (Get-PmmErrorText $_); throw }
