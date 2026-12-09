# Protect My Machine (PMM) - script pack

NIST CSF-aligned endpoint protection toolkit for a single Windows 10/11 workstation.
Windows PowerShell 5.1, run as Administrator. Everything installs to `C:\ProgramData\ProtectMyMachine`.

## Quick start (elevated Windows PowerShell)

```powershell
# 0. Unblock the downloaded files
Get-ChildItem .\ProtectMyMachine -Recurse | Unblock-File

# 1. Preview the logging changes, then apply them (Sysmon + audit policy + PowerShell logging + log sizes)
.\ProtectMyMachine\Scripts\Install-PMMLogging.ps1 -AuditOnly
.\ProtectMyMachine\Scripts\Install-PMMLogging.ps1

# 2. (Optional) edit Config\settings.json - critical folders, Teams webhook, isolation allow-list

# 3. Deploy, lock down, create baselines and schedule everything
.\ProtectMyMachine\Scripts\Register-PMMTasks.ps1

# 4. Turn on real-time "who changed it" auditing for the critical folders
& "$env:ProgramData\ProtectMyMachine\Scripts\Watch-PMMCriticalFolders.ps1" -EnableAuditing

# 5. Confirm the whole solution works end to end (exit 0 = healthy, 1 = warnings, 2 = failures)
& "$env:ProgramData\ProtectMyMachine\Scripts\Test-PMMHealth.ps1"
```

## Scripts by NIST CSF function

| Function | Script | Schedule | Purpose |
|---|---|---|---|
| Identify | Get-PMMInventory.ps1 | Daily 07:30 | Hardware/firmware, software, app updates, admins, ports, services, tasks, browser extensions + change detection |
| Protect | Test-PMMHardening.ps1 | Daily 07:40 | ~50 baseline checks, score, regression (tamper) alerts |
| Protect | Invoke-DailyPatchCheck.ps1 | Daily 09:00 | Windows/Microsoft updates, confirm-first, critical alert |
| Protect | Update-PMMApplications.ps1 | Weekly Tue | Third-party app updates via winget, confirm-first |
| Detect | Install-PMMLogging.ps1 | Once / after changes | Sysmon + Windows audit + PowerShell logging |
| Detect | Watch-PMMCriticalFolders.ps1 | Every 4 h | File integrity monitoring (SHA-256) + SACL auditing |
| Detect | Watch-PMMPersistence.ps1 | Daily + logon | Autostart/persistence changes |
| Detect | Invoke-PMMLogAnalysis.ps1 | Daily 08:10 | ~70 rule-based detections (MITRE ATT&CK) + logging health |
| Detect | Invoke-PMMBehaviorAnalysis.ps1 | Daily 08:30 | Learns normal behaviour, scores novelty and volume anomalies |
| Respond | Invoke-PMMIncidentResponse.ps1 | On demand | -Collect evidence, -Isolate / -Release, -Scan, -StopProcess |
| Recover | Test-PMMRecoveryReadiness.ps1 | Weekly + daily -Export | BitLocker escrow, WinRE, restore points, OneDrive backup, off-box log copy |
| Govern | Test-PMMHealth.ps1 | Daily 10:00 (-Quick) + on demand | Health check of the solution itself: deployment, versions, permissions, jobs, run history, baselines, Sysmon/audit/PowerShell logging, live detection tests (-RunJobs, -TestAlert) |

## Where to look
- `Logs\RunHistory.csv` - one row for every run of every script (outcome, findings, duration)
- `Reports\*.html` - daily human-readable reports
- `Reports\HealthCheck_*.html` - result of the latest health check (what failed and how to fix it)
- Event Viewer > Application, source **ProtectMyMachine**: 4101 run summary, 4200/4201/4202 Medium/High/Critical alerts

## Approving legitimate changes
`Watch-PMMCriticalFolders.ps1 -AcceptChanges` and `Watch-PMMPersistence.ps1 -AcceptChanges` record who accepted what in `Baselines\...\accepted-changes.csv`.

## Rollback
- Audit policy: `auditpol /restore /file:<Baselines\auditpol-backup-*.csv>`
- Sysmon: `C:\ProgramData\ProtectMyMachine\Config\Sysmon\Sysmon64.exe -u`
- Tasks: `Register-PMMTasks.ps1 -Unregister`

## Source control and releases

- Version: see `VERSION`; history in `CHANGELOG.md`.
- Putting the toolkit in Git: `GIT-SETUP.md` (any Git server) or `GITHUB-SETUP.md` (GitHub, with branch protection, pull-request checks and releases). Security rules (Defender/AMSI, signing, secrets): `SECURITY.md`.
- Build a signed release: `.\tools\New-PMMRelease.ps1 -CertificateThumbprint <thumbprint>`.
- Log analysis needs a Defender for Endpoint allow indicator to run; see `SECURITY.md`.
