# Putting Protect My Machine under Git

## 1. One-time setup (Windows PowerShell, not as Administrator)
```powershell
git version
git config --global user.name  "Douglas Bencomo"
git config --global user.email "Douglas.Bencomo@mcb-bank.com"
git config --global core.autocrlf false     # .gitattributes controls line endings
```
If `git` is not found, install Git for Windows through Company Portal or ask the service desk.

## 2. Create the repository
Create an empty **private** repository in the bank's Azure DevOps or GitHub Enterprise (no README, no .gitignore - they are already here).
Name suggestion: `protect-my-machine`. Using GitHub? Follow GITHUB-SETUP.md instead; it covers the same steps plus GitHub settings, checks and releases.

## 3. First commit
Extract ProtectMyMachine.zip to a working folder, for example `C:\Dev\protect-my-machine` (agree this folder with Security Operations - see SECURITY.md about Defender).
```powershell
cd C:\Dev\protect-my-machine
git init -b main
git add .
git status            # check: no Logs, Reports, Baselines, .zip or certificates listed
git commit -m "Protect My Machine 1.4.0"
git remote add origin <repository URL>
git push -u origin main
git tag -a v1.4.0 -m "Release 1.4.0"
git push origin v1.4.0
```

## 4. Day-to-day changes
```powershell
git checkout -b fix/short-description
# edit, test on the pilot machine, update CHANGELOG.md and VERSION
git add .
git commit -m "Short description of the change"
git push -u origin fix/short-description
```
Open a pull request, ask a colleague to review it, then merge to `main`.

## 5. Releasing
```powershell
git checkout main
git pull
.\tools\New-PMMRelease.ps1 -CertificateThumbprint <bank code-signing certificate thumbprint>
git tag -a v<version> -m "Release <version>"
git push origin v<version>
```
Attach `dist\ProtectMyMachine-<version>.zip` to the release and send SHA256SUMS.txt (or confirm the certificate) to Security Operations for the Defender allow indicator.

## 6. Optional quality check before each commit
```powershell
Install-Module PSScriptAnalyzer -Scope CurrentUser
Invoke-ScriptAnalyzer -Path .\Scripts -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
```
