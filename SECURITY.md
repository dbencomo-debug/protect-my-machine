# Security notes

## Repository visibility
This repository holds detection logic for the bank's endpoints. Keep it **private / internal** (Azure DevOps or GitHub Enterprise with SSO). Do not mirror it to a public service: the rules tell an attacker exactly what is and is not watched.

## Microsoft Defender and AMSI
`Scripts/Invoke-PMMLogAnalysis.ps1` contains the names and command patterns of attack tools it hunts for (for example mimikatz, sekurlsa, comsvcs minidump). Defender's Antimalware Scan Interface (AMSI) classifies that content as **Trojan:PowerShell/PSAttackTool.A** and blocks the script when PowerShell loads it. This is a false positive and shows Defender working as designed.

Rules for contributors:
- **Do not obfuscate** strings (Base64, concatenation, character arrays) to get past AMSI. It weakens the control and looks like attacker tradecraft.
- **Do not disable** Defender, AMSI or real-time protection on a machine to run or test the toolkit.
- The supported route is a **Defender for Endpoint allow indicator** created by Security Operations, preferably by the bank's code-signing certificate (survives edits), otherwise by file hash (renew after every change). Confirm that the indicator covers AMSI script detections.
- Cloning this repository on a workstation may itself raise a Defender alert. Clone into a folder covered by the agreed indicator, or work on a build machine agreed with Security Operations.

## Code signing
Scripts are signed at release time, not at commit time (Git line-ending conversion would break a signature). Use `tools/New-PMMRelease.ps1 -CertificateThumbprint <thumbprint>` with the bank's code-signing certificate. Never commit certificates or private keys.

## Secrets
`Config/settings.json` must not contain a real Teams webhook URL or any credential. Put machine-specific values in `Config/settings.local.json` (ignored by Git) or deliver them through Intune.

## Reporting a problem
Report suspected vulnerabilities or detection gaps to the Information Security team, not in a public issue.
