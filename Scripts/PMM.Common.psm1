<#
.SYNOPSIS
    Protect My Machine (PMM) - shared module used by every PMM script.
    Provides: folder layout + hardened permissions, settings, logging, run history,
    alerting (toast, event log, optional Teams webhook) and baseline comparison helpers.
#>

$script:PmmRoot     = Join-Path $env:ProgramData 'ProtectMyMachine'
$script:EventSource = 'ProtectMyMachine'

function Get-PmmPath {
    param([ValidateSet('Root','Scripts','Config','Logs','Reports','Baselines','Evidence','Transcripts')][string]$Name = 'Root')
    if ($Name -eq 'Root') { return $script:PmmRoot }
    Join-Path $script:PmmRoot $Name
}

function Test-PmmAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Initialize-PmmFolders {
    <# Creates the folder tree and locks it down: SYSTEM + Administrators full control,
       standard users read-only. Prevents a non-admin from editing scripts that run elevated. #>
    [CmdletBinding()] param([switch]$SkipAcl)
    foreach ($n in 'Root','Scripts','Config','Logs','Reports','Baselines','Evidence') {
        $p = Get-PmmPath $n
        if (-not (Test-Path $p)) { New-Item -Path $p -ItemType Directory -Force | Out-Null }
    }
    if (-not $SkipAcl -and (Test-PmmAdmin)) {
        # *S-1-5-18 = SYSTEM, *S-1-5-32-544 = Administrators, *S-1-5-32-545 = Users
        # Lock the ROOT folder only, then make everything below it inherit from the root.
        # (Applying /inheritance:r recursively with /T stripped the permissions from existing
        #  files such as the log files, which caused 'Access to the path ... is denied'.)
        & icacls.exe $script:PmmRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /C /Q | Out-Null
        $children = Join-Path $script:PmmRoot '*'
        if (Test-Path $children) { & icacls.exe $children /reset /T /C /Q | Out-Null }
    }
}

function Get-PmmSettings {
    $file = Join-Path (Get-PmmPath Config) 'settings.json'
    $defaults = [ordered]@{
        TeamsWebhookUrl        = ''          # Teams Workflows "When a Teams webhook request is received" URL (optional)
        ToastNotifications     = $true
        MinAlertSeverity       = 'High'      # Info | Medium | High | Critical - minimum severity that pops an alert
        ReportRetentionDays    = 90
        CriticalFolders        = @(
            "$env:SystemRoot\System32\drivers\etc",
            "$env:SystemRoot\System32\Tasks",
            "$env:SystemRoot\System32\GroupPolicy",
            "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
            "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
            (Join-Path $script:PmmRoot 'Scripts'),
            (Join-Path $script:PmmRoot 'Config')
        )
        FimExcludeExtensions   = @('.log','.tmp','.etl')
        FimMaxFileSizeMB       = 200
        LogAnalysisHours       = 24
        FailedLogonThreshold   = 10
        BehaviorLearningDays   = 14
        BehaviorRetentionDays  = 90
        OffBoxExportPath       = ''          # e.g. OneDrive folder; blank = auto-detect OneDrive for Business
        IsolationAllowList     = @()         # IPs/subnets still reachable when the machine is isolated (SOC, EDR)
    }
    if (Test-Path $file) {
        try {
            $user = Get-Content $file -Raw | ConvertFrom-Json
            foreach ($p in $user.PSObject.Properties) { $defaults[$p.Name] = $p.Value }
        } catch { Write-Warning "settings.json is invalid, using defaults: $($_.Exception.Message)" }
    }
    [pscustomobject]$defaults
}

function Write-PmmLog {
    param(
        [Parameter(Mandatory)][string]$Component,
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('Info','Warning','Error')][string]$Level = 'Info',
        [string]$RunId = $script:PmmRunId
    )
    $dir = Get-PmmPath Logs
    if (-not (Test-Path $dir)) { New-Item $dir -ItemType Directory -Force | Out-Null }
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] [{2}] [Run {3}] {4}' -f (Get-Date), $Level.ToUpper(), $Component, $RunId, $Message
    $logFile = Join-Path $dir ("{0}_{1:yyyyMM}.log" -f $Component, (Get-Date))
    try { Add-Content -Path $logFile -Value $line -Encoding UTF8 -ErrorAction Stop }
    catch {
        # Never let a log-file problem stop the run; warn once, the event log entry below is still written.
        if (-not $script:PmmLogWarned) {
            Write-Warning "Cannot write log file $logFile : $($_.Exception.Message). Run: icacls `"$script:PmmRoot`" /reset /T /C"
            $script:PmmLogWarned = $true
        }
    }
    Write-Verbose $line
    $id = @{ Info = 1000; Warning = 2000; Error = 3000 }[$Level]
    Write-PmmEvent -Message "[$Component] [Run $RunId] $Message" -Level $Level -EventId $id
}

function Write-PmmEvent {
    param([string]$Message, [ValidateSet('Info','Warning','Error')][string]$Level = 'Info', [int]$EventId = 1000)
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists($script:EventSource)) {
            New-EventLog -LogName Application -Source $script:EventSource
        }
        $type = @{ Info = 'Information'; Warning = 'Warning'; Error = 'Error' }[$Level]
        if ($Message.Length -gt 31000) { $Message = $Message.Substring(0, 31000) + ' ...[truncated]' }
        Write-EventLog -LogName Application -Source $script:EventSource -EntryType $type -EventId $EventId -Message $Message
    } catch { }
}

function Start-PmmRun {
    <# Call at the start of every script. Returns a run object; finish it with Complete-PmmRun. #>
    param([Parameter(Mandatory)][string]$Component)
    Initialize-PmmFolders -SkipAcl
    $script:PmmRunId = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + ([guid]::NewGuid().ToString().Substring(0,4))
    $run = [ordered]@{
        RunId = $script:PmmRunId; Component = $Component; Computer = $env:COMPUTERNAME
        User = "$env:USERDOMAIN\$env:USERNAME"; Elevated = (Test-PmmAdmin)
        StartTime = (Get-Date); EndTime = $null; DurationSec = 0
        Outcome = 'Started'; Findings = 0; Critical = 0; High = 0; Medium = 0
        Summary = ''; Error = ''
    }
    Write-PmmLog -Component $Component -Message "RUN STARTED (elevated: $($run.Elevated))"
    $run
}

function Invoke-PmmNative {
    <# Runs an external program safely under $ErrorActionPreference = 'Stop'.
       Windows PowerShell 5.1 (and PowerShell ISE in particular) turns any text a program writes to
       its error stream into a terminating 'NativeCommandError' - often with an EMPTY message - even when
       the program succeeded. This wrapper captures both streams as text and returns the real exit code. #>
    param([Parameter(Mandatory)][string]$FilePath, [string[]]$ArgumentList = @())
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 0
    # Some tools (Sysmon) write UTF-16 text: strip the NUL characters; drop empty error-stream records.
    $lines = & $FilePath @ArgumentList 2>&1 | ForEach-Object { ("$_" -replace "`0", '').Trim() } |
        Where-Object { $_ -and $_ -ne 'System.Management.Automation.RemoteException' }
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = @($lines) }
}

function Get-PmmErrorText {
    <# Returns a useful error description even when the exception message is empty. #>
    param($ErrorRecord)
    $msg = $ErrorRecord.Exception.Message
    if ([string]::IsNullOrWhiteSpace($msg)) { $msg = ($ErrorRecord | Out-String).Trim() }
    if ([string]::IsNullOrWhiteSpace($msg)) { $msg = "Unknown error ($($ErrorRecord.Exception.GetType().FullName))" }
    $where = $ErrorRecord.InvocationInfo.PositionMessage
    if ($where) { $msg += " | At: " + (($where -split "`n")[0]).Trim() }
    $msg
}

function Complete-PmmRun {
    <# Writes one row per run to Logs\RunHistory.csv (all components) and an event 4101 summary. #>
    param([Parameter(Mandatory)]$Run, [string]$Outcome, [string]$Summary, [string]$ErrorText)
    if ($Outcome)   { $Run.Outcome = $Outcome }
    if ($Summary)   { $Run.Summary = $Summary }
    if ($ErrorText) { $Run.Error   = $ErrorText; $Run.Outcome = 'Error' }
    $Run.EndTime     = Get-Date
    $Run.DurationSec = [int](($Run.EndTime - $Run.StartTime).TotalSeconds)
    $row = [pscustomobject]$Run
    $row.StartTime = $Run.StartTime.ToString('yyyy-MM-dd HH:mm:ss')
    $row.EndTime   = $Run.EndTime.ToString('yyyy-MM-dd HH:mm:ss')
    try { $row | Export-Csv -Path (Join-Path (Get-PmmPath Logs) 'RunHistory.csv') -Append -NoTypeInformation -Encoding UTF8 } catch { }
    $text = "RUN SUMMARY | $($Run.Component) | Outcome: $($Run.Outcome) | Findings: $($Run.Findings) (Critical $($Run.Critical), High $($Run.High), Medium $($Run.Medium)) | $($Run.Summary) | $($Run.DurationSec)s"
    if ($Run.Error) { $text += " | Error: $($Run.Error)" }
    $lvl = if ($Run.Error) { 'Error' } elseif ($Run.Critical -or $Run.High) { 'Warning' } else { 'Info' }
    Write-PmmLog -Component $Run.Component -Message $text -Level $lvl
    Write-PmmEvent -Message $text -Level $lvl -EventId 4101
}

function Add-PmmFindingCount {
    param($Run, [string]$Severity, [int]$Count = 1)
    $Run.Findings += $Count
    if ($Severity -in 'Critical','High','Medium') { $Run[$Severity] += $Count }
}

function Get-SeverityRank { param([string]$Severity) @{ Info = 0; Low = 1; Medium = 2; High = 3; Critical = 4 }[$Severity] }

function Send-PmmAlert {
    <# Alert through every configured channel. Event IDs: 4200 Medium, 4201 High, 4202 Critical. #>
    param(
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Message,
        [ValidateSet('Info','Medium','High','Critical')][string]$Severity = 'High',
        [string]$Component = 'PMM'
    )
    $settings = Get-PmmSettings
    $eventId  = @{ Info = 4199; Medium = 4200; High = 4201; Critical = 4202 }[$Severity]
    $lvl      = if ($Severity -in 'High','Critical') { 'Warning' } else { 'Info' }
    if ($Severity -eq 'Critical') { $lvl = 'Error' }
    Write-PmmEvent -Message "[$Component] [$Severity] $Title - $Message" -Level $lvl -EventId $eventId
    Write-PmmLog -Component $Component -Message "ALERT [$Severity] $Title - $Message" -Level $lvl

    if ((Get-SeverityRank $Severity) -lt (Get-SeverityRank $settings.MinAlertSeverity)) { return }

    if ($settings.ToastNotifications) { Show-PmmToast -Title "[$Severity] $Title" -Body $Message -Urgent:($Severity -eq 'Critical') }

    if ($settings.TeamsWebhookUrl) {
        $color = @{ Info = 'Default'; Medium = 'Warning'; High = 'Attention'; Critical = 'Attention' }[$Severity]
        $card = @{
            type = 'message'
            attachments = @(@{
                contentType = 'application/vnd.microsoft.card.adaptive'
                content = @{
                    '$schema' = 'http://adaptivecards.io/schemas/adaptive-card.json'; type = 'AdaptiveCard'; version = '1.4'
                    body = @(
                        @{ type = 'TextBlock'; text = "[$Severity] $Title"; weight = 'Bolder'; size = 'Medium'; color = $color; wrap = $true },
                        @{ type = 'TextBlock'; text = "$env:COMPUTERNAME - $Component - $(Get-Date -Format 'yyyy-MM-dd HH:mm')"; isSubtle = $true; spacing = 'None' },
                        @{ type = 'TextBlock'; text = $Message; wrap = $true }
                    )
                }
            })
        }
        try {
            Invoke-RestMethod -Uri $settings.TeamsWebhookUrl -Method Post -ContentType 'application/json' `
                -Body ($card | ConvertTo-Json -Depth 10) -TimeoutSec 20 | Out-Null
        } catch { Write-PmmLog -Component $Component -Message "Teams alert failed: $($_.Exception.Message)" -Level Warning }
    }
}

function Show-PmmToast {
    param([string]$Title, [string]$Body, [switch]$Urgent)
    try {
        [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
        [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
        $t = [Security.SecurityElement]::Escape($Title); $b = [Security.SecurityElement]::Escape(($Body -replace '\s+', ' '))
        if ($b.Length -gt 400) { $b = $b.Substring(0, 400) + '...' }
        $scenario = if ($Urgent) { ' scenario="reminder"' } else { '' }
        $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
        $xml.LoadXml("<toast$scenario><visual><binding template=`"ToastGeneric`"><text>$t</text><text>$b</text></binding></visual><actions><action content=`"Dismiss`" arguments=`"dismiss`" activationType=`"system`"/></actions></toast>")
        $appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show([Windows.UI.Notifications.ToastNotification]::new($xml))
    } catch { }   # no interactive session (e.g. running as SYSTEM) - event log / Teams still carry the alert
}

function Compare-PmmSnapshot {
    <# Generic diff of two object sets. Returns Added / Removed / Changed rows. #>
    param([object[]]$Reference, [object[]]$Current, [Parameter(Mandatory)][string]$Key, [string[]]$Properties)
    $ref = @{}; foreach ($r in @($Reference)) { if ($r) { $ref[[string]$r.$Key] = $r } }
    $cur = @{}; foreach ($c in @($Current))   { if ($c) { $cur[[string]$c.$Key] = $c } }
    foreach ($k in $cur.Keys) {
        if (-not $ref.ContainsKey($k)) { [pscustomobject]@{ Change = 'Added'; Key = $k; Before = $null; After = $cur[$k]; Detail = '' }; continue }
        if ($Properties) {
            $diffs = foreach ($p in $Properties) {
                if ([string]$ref[$k].$p -ne [string]$cur[$k].$p) { "$p`: '$($ref[$k].$p)' -> '$($cur[$k].$p)'" }
            }
            if ($diffs) { [pscustomobject]@{ Change = 'Changed'; Key = $k; Before = $ref[$k]; After = $cur[$k]; Detail = ($diffs -join '; ') } }
        }
    }
    foreach ($k in $ref.Keys) {
        if (-not $cur.ContainsKey($k)) { [pscustomobject]@{ Change = 'Removed'; Key = $k; Before = $ref[$k]; After = $null; Detail = '' } }
    }
}

function Save-PmmJson { param($Object, [string]$Path) $Object | ConvertTo-Json -Depth 8 | Set-Content -Path $Path -Encoding UTF8 }
function Read-PmmJson { param([string]$Path) if (Test-Path $Path) { Get-Content $Path -Raw | ConvertFrom-Json } }

function Get-PmmFileSigner {
    param([string]$Path)
    # Clean up values taken from the registry/services: surrounding quotes, spaces, environment variables.
    if ($Path) { $Path = [Environment]::ExpandEnvironmentVariables($Path).Trim().Trim('"').Trim() }
    if ([string]::IsNullOrWhiteSpace($Path)) { return 'NoPath' }
    if ($Path.IndexOfAny([IO.Path]::GetInvalidPathChars()) -ge 0 -or $Path -match '["<>|*?]') { return 'InvalidPath' }
    try { if (-not (Test-Path -LiteralPath $Path -PathType Leaf -ErrorAction Stop)) { return 'FileNotFound' } }
    catch { return 'InvalidPath' }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path
        if ($sig.Status -eq 'Valid') { return ($sig.SignerCertificate.Subject -replace '^CN=([^,]+).*$', '$1') }
        return "Unsigned/$($sig.Status)"
    } catch { return 'Unknown' }
}

function Get-PmmFileName {
    <# File name from a path WITHOUT throwing: event fields can hold quotes, '<unknown process>' or other
       characters that make [IO.Path]::GetFileName fail with 'Illegal characters in path'. Returns lower case. #>
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $p = $Path.Trim().Trim('"').TrimEnd('\', '/')
    $i = $p.LastIndexOfAny([char[]]@('\', '/'))
    if ($i -ge 0) { $p = $p.Substring($i + 1) }
    $p.ToLower()
}

function Resolve-PmmCommandPath {
    <# Extracts the executable path from a command line such as '"C:\x\y.exe" -arg' or 'rundll32.exe x.dll,Run'. #>
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $cl = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($cl -match '^"([^"]*)"') { $q = $Matches[1].Trim(); if ($q) { return $q } else { return $null } }
    if ($cl -match '^(.+?\.(exe|dll|bat|cmd|ps1|vbs|js|com|scr))(\s|$|,)') { return $Matches[1] }
    $first = (($cl -split '\s+')[0]).Trim('"')
    if ($first) { $first } else { $null }
}

function Write-PmmHtmlReport {
    param([string]$Title, [string]$Path, [object[]]$Findings, [string]$IntroHtml = '')
    $style = @'
<style>body{font-family:Segoe UI,Arial;margin:24px;color:#1a1a1a}h1{color:#1f3864}table{border-collapse:collapse;width:100%;font-size:12px}
th{background:#1f3864;color:#fff;text-align:left;padding:6px}td{border-bottom:1px solid #ddd;padding:5px;vertical-align:top}
.Critical{background:#f8d7da}.High{background:#fde2c8}.Medium{background:#fff3cd}</style>
'@
    $rows = foreach ($f in $Findings) {
        $cells = foreach ($p in $f.PSObject.Properties) { "<td>$([Net.WebUtility]::HtmlEncode([string]$p.Value))</td>" }
        "<tr class=`"$($f.Severity)`">$($cells -join '')</tr>"
    }
    $head = if ($Findings) { ($Findings[0].PSObject.Properties.Name | ForEach-Object { "<th>$_</th>" }) -join '' } else { '' }
    $body = if ($Findings) { "<table><tr>$head</tr>$($rows -join "`n")</table>" } else { '<p>No findings.</p>' }
    "<html><head><meta charset='utf-8'><title>$Title</title>$style</head><body><h1>$Title</h1><p>$env:COMPUTERNAME - generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>$IntroHtml$body</body></html>" |
        Set-Content -Path $Path -Encoding UTF8
}

function Remove-PmmOldFiles {
    param([int]$Days = 90)
    foreach ($n in 'Reports','Evidence') {
        Get-ChildItem (Get-PmmPath $n) -File -Recurse -ErrorAction SilentlyContinue |
            Where-Object LastWriteTime -lt (Get-Date).AddDays(-$Days) | Remove-Item -Force -ErrorAction SilentlyContinue
    }
}

$script:PmmTemplateCache = @{}
function Get-PmmEventFieldNames {
    <# Field names of an event, read ONCE per provider/event id/version from the provider's manifest.
       Lets ConvertFrom-PmmEvent use the fast Properties array instead of parsing XML for every event
       (10x+ faster on large Sysmon/Security logs). Returns $null when the template is unknown. #>
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Event)
    $key = "$($Event.ProviderName)|$($Event.Id)|$($Event.Version)"
    if ($script:PmmTemplateCache.ContainsKey($key)) { return $script:PmmTemplateCache[$key] }
    $provKey = "provider|$($Event.ProviderName)"
    if (-not $script:PmmTemplateCache.ContainsKey($provKey)) {
        $defs = @()
        try { $defs = @((Get-WinEvent -ListProvider $Event.ProviderName -ErrorAction Stop).Events) } catch { }
        $script:PmmTemplateCache[$provKey] = $defs
    }
    $names = $null
    try {
        $def = $script:PmmTemplateCache[$provKey] | Where-Object { $_.Id -eq $Event.Id -and $_.Version -eq $Event.Version } | Select-Object -First 1
        if ($def -and $def.Template) {
            $n = @(([xml]$def.Template).template.data | ForEach-Object { $_.name })
            if ($n.Count -and -not ($n -contains $null)) { $names = $n }
        }
    } catch { }
    $script:PmmTemplateCache[$key] = $names
    $names
}

function ConvertFrom-PmmEvent {
    <# Flattens an EventLogRecord into an object with Time, Id, Log, Level + every EventData/UserData field. #>
    param([Parameter(ValueFromPipeline)][System.Diagnostics.Eventing.Reader.EventRecord]$Event)
    process {
        $h = [ordered]@{ Time = $Event.TimeCreated; Id = $Event.Id; Log = $Event.LogName; Level = $(switch ([int]$Event.Level) { 1 { 'Critical' } 2 { 'Error' } 3 { 'Warning' } 5 { 'Verbose' } default { 'Information' } }); Provider = $Event.ProviderName; RecordId = $Event.RecordId }
        # Fast path: field names from the provider template + the Properties array (no XML parsing)
        $names = Get-PmmEventFieldNames $Event
        $props = $Event.Properties
        if ($names -and $props -and $names.Count -eq $props.Count) {
            for ($i = 0; $i -lt $names.Count; $i++) {
                $v = $props[$i].Value
                $h[$names[$i]] = if ($null -eq $v) { $null } elseif ($v -is [guid]) { '{' + $v.ToString().ToUpper() + '}' } else { "$v" }
            }
            return [pscustomobject]$h
        }
        try {
            $x = [xml]$Event.ToXml()
            foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $h[$d.Name] = $d.'#text' } }
            if (-not $x.Event.EventData -and $x.Event.UserData) { foreach ($n in $x.Event.UserData.FirstChild.ChildNodes) { $h[$n.LocalName] = $n.InnerText } }
            if (-not $x.Event.EventData.Data.Name -and $x.Event.EventData.Data) { $i = 0; foreach ($d in $x.Event.EventData.Data) { $h["param$((++$i))"] = "$d" } }
        } catch { }
        [pscustomobject]$h
    }
}

function Get-PmmEvents {
    <# Fast, safe event reader: returns flattened events (newest first), or nothing if the log is missing/empty.
       Uses EventLogReader directly: Get-WinEvent formats the full message text of every event, which made
       the daily analysis of a busy Sysmon log take 15+ minutes. The message text is not needed here. #>
    param([string]$LogName, [int[]]$Id, [datetime]$StartTime, [int]$MaxEvents = 200000)
    $conds = @()
    if ($Id) { $conds += '(' + (($Id | ForEach-Object { "EventID=$_" }) -join ' or ') + ')' }
    if ($StartTime) { $conds += "TimeCreated[@SystemTime>='" + $StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') + "']" }
    $xpath = if ($conds) { "*[System[$($conds -join ' and ')]]" } else { '*' }
    $reader = $null
    try {
        $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($LogName, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
        $query.ReverseDirection = $true
        $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
        $n = 0
        while ($n -lt $MaxEvents) {
            $e = $reader.ReadEvent()
            if ($null -eq $e) { break }
            $n++
            ConvertFrom-PmmEvent -Event $e
            $e.Dispose()
        }
    } catch { } finally { if ($reader) { $reader.Dispose() } }
}

Export-ModuleMember -Function *-Pmm*, ConvertFrom-PmmEvent, Get-PmmEvents, Get-SeverityRank, Initialize-PmmFolders, Test-PmmAdmin, Get-PmmPath, Get-PmmSettings
