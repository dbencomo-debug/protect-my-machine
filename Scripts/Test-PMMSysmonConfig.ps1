#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Protect My Machine - finds which part of a Sysmon configuration makes Sysmon fail or crash,
    and builds a "safe" configuration that leaves out only the rules Sysmon cannot handle.

.DESCRIPTION
    Sysmon must already be installed (it can be running with its default configuration).
    1. Tests the global settings alone (hash algorithms, revocation check, DNS lookup).
    2. Tests every RuleGroup on its own.
    3. For every RuleGroup that fails, tests each rule inside it on its own.
    4. Writes Config\sysmonconfig-pmm-safe.xml = full configuration minus the failing rules, and tests it.
    5. With -ApplySafe the safe configuration is applied; otherwise Sysmon is put back on its default configuration.
    A report is saved to C:\ProgramData\ProtectMyMachine\Reports\SysmonConfigTest_<date>.csv

.EXAMPLE
    .\Test-PMMSysmonConfig.ps1                 # diagnose only
    .\Test-PMMSysmonConfig.ps1 -ApplySafe      # diagnose and apply the safe configuration
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path (Split-Path $PSScriptRoot) 'Config\sysmonconfig-pmm.xml'),
    [switch]$ApplySafe
)
$ErrorActionPreference = 'Stop'

$svc = Get-CimInstance Win32_Service -Filter "Name='Sysmon64' OR Name='Sysmon'" | Select-Object -First 1
if (-not $svc) { throw 'Sysmon is not installed. Install it first (Install-PMMLogging.ps1 installs it with the default configuration even if the PMM configuration fails).' }
$sysmon = ($svc.PathName -replace '"', '').Trim()
if (-not (Test-Path $ConfigPath)) { throw "Configuration not found: $ConfigPath" }

$root    = 'C:\ProgramData\ProtectMyMachine'
$tmpDir  = Join-Path $env:TEMP ('pmm-sysmontest-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
New-Item $tmpDir -ItemType Directory -Force | Out-Null
$results = New-Object System.Collections.Generic.List[object]
$n = 0

function Invoke-SysmonConfig([string]$File) {
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 0
    $out = & $sysmon -c $File 2>&1 | ForEach-Object { ("$_" -replace "`0", '').Trim() } |
        Where-Object { $_ -and $_ -ne 'System.Management.Automation.RemoteException' -and
                       $_ -notmatch '^(System Monitor|Copyright|Sysinternals|By Mark|Using libxml2|Loading configuration|Sysmon schema)' }
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = (@($out) -join ' / ') }
}

function Test-Doc([xml]$Doc, [string]$Stage, [string]$Label) {
    $script:n++
    $file = Join-Path $tmpDir ("test{0:000}.xml" -f $script:n)
    $Doc.Save($file)
    $r = Invoke-SysmonConfig $file
    $res = if ($r.ExitCode -eq 0) { 'OK' } elseif ($r.ExitCode -eq -1073740791) { 'CRASH' } else { 'ERROR' }
    $row = [pscustomobject]@{ Stage = $Stage; Test = $Label; Result = $res; ExitCode = $r.ExitCode; SysmonSays = $r.Output }
    $results.Add($row)
    $color = @{ OK = 'Green'; CRASH = 'Red'; ERROR = 'Yellow' }[$res]
    Write-Host ("  [{0,-5}] {1}: {2}" -f $res, $Stage, $Label) -ForegroundColor $color
    $res -eq 'OK'
}

[xml]$full = Get-Content $ConfigPath -Raw
$ef = $full.DocumentElement.SelectSingleNode('EventFiltering')
$groups = @($ef.SelectNodes('RuleGroup'))

# Base document = global settings, empty EventFiltering
function New-BaseDoc { $d = $full.Clone(); $e = $d.DocumentElement.SelectSingleNode('EventFiltering'); @($e.ChildNodes) | ForEach-Object { [void]$e.RemoveChild($_) }; $d }

Write-Host "Testing Sysmon configuration: $ConfigPath" -ForegroundColor Cyan
Write-Host "Sysmon: $sysmon`n"

# ---- 1. Global settings ----
Write-Host '1. Global settings' -ForegroundColor Cyan
$headerOk = Test-Doc (New-BaseDoc) 'Settings' 'Global settings only (no rules)'
if (-not $headerOk) {
    foreach ($s in @($full.DocumentElement.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.LocalName -ne 'EventFiltering' })) {
        $d = New-BaseDoc; $x = $d.DocumentElement.SelectSingleNode($s.LocalName); [void]$d.DocumentElement.RemoveChild($x)
        [void](Test-Doc $d 'Settings' "Without <$($s.LocalName)>")
    }
}

# ---- 2. Each RuleGroup alone ----
Write-Host "`n2. Rule groups ($($groups.Count))" -ForegroundColor Cyan
$badGroups = @()
foreach ($g in $groups) {
    $d = New-BaseDoc; $e = $d.DocumentElement.SelectSingleNode('EventFiltering'); [void]$e.AppendChild($d.ImportNode($g, $true))
    if (-not (Test-Doc $d 'Group' $g.GetAttribute('name'))) { $badGroups += $g }
}

# ---- 3. Each rule inside a failing group ----
$badRules = @()
if ($badGroups) { Write-Host "`n3. Rules inside failing groups" -ForegroundColor Cyan }
foreach ($g in $badGroups) {
    $filter = @($g.ChildNodes | Where-Object NodeType -eq 'Element')[0]
    $rules = @($filter.ChildNodes | Where-Object NodeType -eq 'Element')
    $anyRuleBad = $false
    for ($i = 0; $i -lt $rules.Count; $i++) {
        $d = New-BaseDoc; $e = $d.DocumentElement.SelectSingleNode('EventFiltering')
        $gc = $d.ImportNode($g, $true); [void]$e.AppendChild($gc)
        $fc = @($gc.ChildNodes | Where-Object NodeType -eq 'Element')[0]
        $kids = @($fc.ChildNodes | Where-Object NodeType -eq 'Element')
        for ($k = 0; $k -lt $kids.Count; $k++) { if ($k -ne $i) { [void]$fc.RemoveChild($kids[$k]) } }
        $r = $rules[$i]
        $label = "$($g.GetAttribute('name')) > <$($r.LocalName) condition=`"$($r.GetAttribute('condition'))`">$($r.InnerText)"
        if (-not (Test-Doc $d 'Rule' $label)) { $badRules += [pscustomobject]@{ Group = $g.GetAttribute('name'); Index = $i; Label = $label }; $anyRuleBad = $true }
    }
    if (-not $anyRuleBad) { $badRules += [pscustomobject]@{ Group = $g.GetAttribute('name'); Index = -1; Label = "$($g.GetAttribute('name')) (whole group - no single rule fails alone)" } }
}

# ---- 4. Safe configuration ----
$safe = $full.Clone()
$se = $safe.DocumentElement.SelectSingleNode('EventFiltering')
foreach ($grpName in ($badRules.Group | Select-Object -Unique)) {
    $sg = @($se.SelectNodes('RuleGroup') | Where-Object { $_.GetAttribute('name') -eq $grpName })[0]
    $idx = @($badRules | Where-Object Group -eq $grpName | ForEach-Object Index)
    if ($idx -contains -1) { [void]$se.RemoveChild($sg); continue }
    $sf = @($sg.ChildNodes | Where-Object NodeType -eq 'Element')[0]
    $sk = @($sf.ChildNodes | Where-Object NodeType -eq 'Element')
    foreach ($i in $idx) { [void]$sf.RemoveChild($sk[$i]) }
    if (-not @($sf.ChildNodes | Where-Object NodeType -eq 'Element')) { [void]$se.RemoveChild($sg) }
}
$safePath = Join-Path (Split-Path $ConfigPath) 'sysmonconfig-pmm-safe.xml'
$safe.Save($safePath)
Write-Host "`n4. Safe configuration" -ForegroundColor Cyan
$safeOk = Test-Doc $safe 'Safe' "Full config minus $($badRules.Count) failing rule(s)"

# ---- 5. Leave Sysmon in a known state ----
if ($ApplySafe -and $safeOk) {
    $r = Invoke-SysmonConfig $safePath
    Write-Host "`nApplied the safe configuration (exit $($r.ExitCode))." -ForegroundColor Green
    if (Test-Path (Join-Path $root 'Config')) { Copy-Item $safePath (Join-Path $root 'Config\sysmonconfig-pmm.xml') -Force -ErrorAction SilentlyContinue }
} else {
    $ErrorActionPreference = 'Continue'; & $sysmon -c -- 2>&1 | Out-Null; $ErrorActionPreference = 'Stop'
    Write-Host "`nSysmon left on its DEFAULT configuration." -ForegroundColor Yellow
}

# ---- Report ----
$repDir = Join-Path $root 'Reports'; New-Item $repDir -ItemType Directory -Force | Out-Null
$rep = Join-Path $repDir ("SysmonConfigTest_{0:yyyyMMdd-HHmmss}.csv" -f (Get-Date))
$results | Export-Csv $rep -NoTypeInformation -Encoding UTF8
Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "`n===== RESULT =====" -ForegroundColor Cyan
if (-not $headerOk) { Write-Host 'The GLOBAL SETTINGS fail - see the "Without <...>" lines above.' -ForegroundColor Red }
if ($badRules) {
    Write-Host 'Rules Sysmon cannot handle:' -ForegroundColor Red
    $badRules | ForEach-Object { Write-Host "  - $($_.Label)" -ForegroundColor Red }
} elseif ($headerOk) { Write-Host 'Every part works on its own.' -ForegroundColor Green }
Write-Host "Safe configuration: $safePath ($(if ($safeOk) { 'works' } else { 'still FAILS' }))"
Write-Host "Report: $rep"
