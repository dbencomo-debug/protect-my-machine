# Changelog

All notable changes to Protect My Machine. Dates are local (America/La_Paz).

## [1.4.0] - 2026-12-09
### Fixed
- Log analysis: the "Privilege escalation to SYSTEM from shell" rule no longer fires for the LOCAL SERVICE and NETWORK SERVICE accounts, which run at System integrity by design (422 false positives on the pilot).
- Log analysis: multicast (224.0.0.0/4, ff0x::) and broadcast (255.255.255.255) traffic is treated as local, so mDNS, LLMNR, SSDP and WS-Discovery no longer raise "LOLBin outbound connection".
### Added
- Source control files: .gitignore, .gitattributes, VERSION, CHANGELOG, SECURITY, PSScriptAnalyzer settings, GIT-SETUP and a release script (tools/New-PMMRelease.ps1).
- GitHub: GITHUB-SETUP.md, a "PowerShell checks" workflow (syntax check, PSScriptAnalyzer, version/changelog match) that runs on every pull request, CODEOWNERS and a pull-request template.

## [1.3.0] - 2026-12-02
### Changed
- Shared module: event reading rewritten with EventLogReader and XPath filters, and event field names cached per provider. Behaviour analysis run time fell from 14.7 to 3.0 minutes.
- Event level is taken from the numeric level, not the formatted message.

## [1.2.0] - 2026-12-02
### Fixed
- Health check retries transient Task Scheduler "Call cancelled" (0x80041032) errors; the -RunJobs wait is now 45 minutes with progress lines.

## [1.1.0] - 2026-12-02
### Added
- Test-PMMHealth.ps1: end-to-end health check of deployment, permissions, schedules, run history, baselines, telemetry, live event tests and dependencies. Scheduled daily at 10:00 with -Quick.
### Fixed
- Inventory: syntax error introduced by a comment inside a pipeline.
- Behaviour and log analysis: "Illegal characters in path" when an event field is not a valid path (new Get-PmmFileName helper).
- File integrity: file-extension errors on unusual paths.
- Health check: Sysmon driver detection now uses the SysmonDrv service and the filter-driver list.

## [1.0.0] - 2026-11-26
### Added
- Initial toolkit: daily patch check with confirmation and critical-vulnerability alerts, inventory, hardening audit, third-party updates, file integrity, persistence, log analysis, behaviour analysis, incident response, recovery readiness, Sysmon configuration, logging installer and task registration.
