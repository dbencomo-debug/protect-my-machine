#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Protect My Machine - DETECT: File Integrity Monitoring (FIM) for critical folders.

.DESCRIPTION
    Two complementary layers:
      1. Integrity (this script, scheduled every 4 h): SHA-256 baseline of every file in the folders
         listed in Config\settings.json -> CriticalFolders. Each run reports files Added / Removed / Modified
         (hash, size, owner, signer) since the approved baseline.
      2. Attribution (real time): -EnableAuditing adds a SACL to each folder so Windows writes Security
         event 4663 (who + which process changed the file). Sysmon events 11/23/26 add process detail.
         Invoke-PMMLogAnalysis.ps1 correlates those events.

    Severity: changes in PMM's own Scripts/Config folders = Critical (tamper);
              executables/scripts or System32 locations = High; other changes = Medium.
    Changes keep alerting until you review them and run -AcceptChanges (approved change workflow).

.PARAMETER Baseline        Create/overwrite the baseline (first run, or after an approved change window).
.PARAMETER AcceptChanges   Accept the currently detected changes into the baseline (records who accepted).
.PARAMETER EnableAuditing  Add Success audit SACLs (write/delete/permission change) to the critical folders.
.PARAMETER Folder          Override the folder list for this run.
#>
[CmdletBinding()]
param([switch]$Baseline, [switch]$AcceptChanges, [switch]$EnableAuditing, [string[]]$Folder, [switch]$NoAlerts)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PMM.Common.psm1') -Force
$C = 'FIM'
$run = Start-PmmRun -Component $C
$settings = Get-PmmSettings
$folders  = if ($Folder) { $Folder } else { @($settings.CriticalFolders) }
$folders  = $folders | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Where-Object { Test-Path $_ }
$stateDir = Join-Path (Get-PmmPath Baselines) 'FIM'; New-Item $stateDir -ItemType Directory -Force | Out-Null
$baseFile = Join-Path $stateDir 'baseline.json'
$execExt  = '.exe','.dll','.sys','.ps1','.psm1','.psd1','.bat','.cmd','.vbs','.js','.hta','.scr','.msi','.lnk','.xml','.job'

function Get-FolderState {
    foreach ($f in $folders) {
        Get-ChildItem -LiteralPath $f -File -Recurse -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -notin $settings.FimExcludeExtensions -and $_.Length -le ($settings.FimMaxFileSizeMB * 1MB) } |
            ForEach-Object {
                $hash  = try { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { 'LOCKED' }
                $owner = try { (Get-Acl -LiteralPath $_.FullName).Owner } catch { '' }
                [pscustomobject]@{
                    Key = $_.FullName.ToLower(); Path = $_.FullName; Hash = $hash; Size = $_.Length
                    LastWrite = $_.LastWriteTimeUtc.ToString('s'); Owner = $owner
                    Signer = if ($_.Extension -in '.exe','.dll','.sys','.ps1','.psm1','.msi') { Get-PmmFileSigner $_.FullName } else { '' }
                }
            }
    }
}

try {
    if ($EnableAuditing) {
        foreach ($f in $folders) {
            $acl = Get-Acl -LiteralPath $f -Audit
            $rights = [Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
            $rule = New-Object Security.AccessControl.FileSystemAuditRule('Everyone', $rights, 'ContainerInherit, ObjectInherit', 'None', 'Success')
            $acl.AddAuditRule($rule); Set-Acl -LiteralPath $f -AclObject $acl
            Write-PmmLog $C "Audit SACL applied to $f (Security event 4663 on write/delete/permission change)."
        }
        Write-Host "Auditing enabled on $($folders.Count) folder(s). Make sure 'File System' auditing is on (Install-PMMLogging.ps1)." -ForegroundColor Green
    }

    $current = @(Get-FolderState)
    if ($Baseline -or -not (Test-Path $baseFile)) {
        Save-PmmJson -Object @{ Created = (Get-Date).ToString('s'); By = "$env:USERDOMAIN\$env:USERNAME"; Folders = $folders; Files = $current } -Path $baseFile
        Copy-Item $baseFile (Join-Path $stateDir ("baseline_{0:yyyyMMdd-HHmmss}.json" -f (Get-Date)))
        Complete-PmmRun -Run $run -Outcome 'BaselineCreated' -Summary "$($current.Count) files in $($folders.Count) folders baselined."
        return
    }

    $base = Read-PmmJson $baseFile
    $diff = @(Compare-PmmSnapshot -Reference $base.Files -Current $current -Key 'Key' -Properties 'Hash','Owner','Signer')
    $pmmRoot = (Get-PmmPath Root).ToLower()
    $findings = foreach ($d in $diff) {
        $obj  = if ($d.After) { $d.After } else { $d.Before }
        $ext  = try { [IO.Path]::GetExtension($obj.Path).ToLower() } catch { '' }
        $sev  = if ($d.Key.StartsWith($pmmRoot)) { 'Critical' }
                elseif ($ext -in $execExt -or $d.Key -like '*\system32\*') { 'High' }
                else { 'Medium' }
        if ($d.Change -eq 'Added' -and $obj.Signer -like 'Unsigned*' -and $ext -in '.exe','.dll','.sys') { $sev = 'Critical' }
        [pscustomobject]@{ Severity = $sev; Change = $d.Change; Path = $obj.Path; Detail = $d.Detail; Signer = $obj.Signer; Owner = $obj.Owner; LastWriteUtc = $obj.LastWrite }
    }
    $findings = @($findings | Sort-Object { -(Get-SeverityRank $_.Severity) }, Path)

    if ($AcceptChanges) {
        Save-PmmJson -Object @{ Created = (Get-Date).ToString('s'); By = "$env:USERDOMAIN\$env:USERNAME"; Folders = $folders; Files = $current } -Path $baseFile
        $findings | Select-Object *, @{ n = 'AcceptedBy'; e = { "$env:USERDOMAIN\$env:USERNAME" } }, @{ n = 'AcceptedAt'; e = { (Get-Date).ToString('s') } } |
            Export-Csv (Join-Path $stateDir 'accepted-changes.csv') -Append -NoTypeInformation -Encoding UTF8
        Complete-PmmRun -Run $run -Outcome 'ChangesAccepted' -Summary "$($findings.Count) change(s) accepted into baseline."
        return
    }

    foreach ($f in $findings) { Add-PmmFindingCount $run $f.Severity }
    if ($findings) {
        $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        $findings | Export-Csv (Join-Path (Get-PmmPath Reports) "FIM_$stamp.csv") -NoTypeInformation -Encoding UTF8
        Write-PmmHtmlReport -Title 'File Integrity Monitoring - changes vs baseline' -Path (Join-Path (Get-PmmPath Reports) "FIM_$stamp.html") -Findings $findings `
            -IntroHtml "<p>Baseline from $($base.Created) by $($base.By). Review each change; if legitimate run <b>Watch-PMMCriticalFolders.ps1 -AcceptChanges</b>.</p>"
        if (-not $NoAlerts) {
            $top = $findings | Select-Object -First 8 | ForEach-Object { "$($_.Change): $($_.Path)" }
            $sev = $findings[0].Severity
            Send-PmmAlert -Component $C -Severity $sev -Title "$($findings.Count) change(s) in critical folders" -Message (($top -join "`n") + $(if ($findings.Count -gt 8) { "`n...and $($findings.Count - 8) more" }))
        }
    }
    Complete-PmmRun -Run $run -Outcome $(if ($findings) { 'ChangesDetected' } else { 'NoChanges' }) -Summary "$($current.Count) files checked, $($findings.Count) change(s)."
}
catch { Complete-PmmRun -Run $run -ErrorText (Get-PmmErrorText $_); throw }
