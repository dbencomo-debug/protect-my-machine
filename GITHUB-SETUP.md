# Publishing Protect My Machine on GitHub

These steps assume the bank's GitHub Enterprise organisation (or a GitHub organisation approved by IT).
Keep the repository **private**: the detection rules describe what the bank looks for, and the
code contains attack-tool names that other people's antivirus tools may flag.

## 1. One-time setup on your workstation (Windows PowerShell, not as Administrator)
```powershell
git version
gh version                                   # GitHub CLI; optional but makes steps 2, 6 and 7 one-liners
git config --global user.name  "Douglas Bencomo"
git config --global user.email "Douglas.Bencomo@mcb-bank.com"
git config --global core.autocrlf false      # .gitattributes controls line endings
```
If `git` or `gh` is not found, install Git for Windows and GitHub CLI through Company Portal or ask the service desk.
Git for Windows includes Git Credential Manager, which opens a browser sign-in the first time you push.

Sign in to GitHub from the command line (only needed for `gh`):
```powershell
gh auth login --hostname github.com --git-protocol https --web
# GitHub Enterprise Server: use your server host name instead of github.com
```
If the organisation uses single sign-on, authorise your session or token for the organisation when GitHub asks.

## 2. Create the private repository
Web: GitHub > your organisation > **New repository** > name `protect-my-machine` > **Private** >
leave "Add a README", ".gitignore" and "license" **unticked** (they are already in the package) > **Create repository**.

Or with the GitHub CLI:
```powershell
gh repo create <organisation>/protect-my-machine --private --description "Protect My Machine - endpoint security toolkit (NIST CSF)"
```

## 3. First commit and push
Extract ProtectMyMachine.zip (right-click > Properties > Unblock first) to a working folder, for example
`C:\Dev\protect-my-machine`. Agree this folder with Security Operations first (see SECURITY.md about Defender).
```powershell
cd C:\Dev\protect-my-machine
git init -b main
git add .
git status            # check: no Logs, Reports, Baselines, .zip or certificates listed
git commit -m "Protect My Machine 1.4.0"
git remote add origin https://github.com/<organisation>/protect-my-machine.git
git push -u origin main
git tag -a v1.4.0 -m "Release 1.4.0"
git push origin v1.4.0
```

## 4. Protect the repository (Settings, once)
- **Settings > Branches > Add branch ruleset (or protection rule) for `main`**: require a pull request,
  require 1 approval, require the "PowerShell checks" status check, block force pushes and deletion.
- **Settings > Code security**: turn on **Secret scanning** and **Push protection** (if your plan includes them),
  so a password or key is rejected before it reaches GitHub.
- **Settings > Collaborators and teams**: give the Information Security team Write, everyone else no access.
- **Settings > Actions > General**: allow only actions created by GitHub (the included workflow uses only those).
- `.github/CODEOWNERS` already asks for your review on every change; edit it if a team should own it instead.

## 5. Day-to-day changes
```powershell
git checkout main
git pull
git checkout -b fix/short-description
# edit, test on the pilot machine, update CHANGELOG.md and VERSION
git add .
git commit -m "Short description of the change"
git push -u origin fix/short-description
gh pr create --fill --base main            # or open the pull request on the web
```
The "PowerShell checks" workflow runs on every pull request (syntax check of every script plus
PSScriptAnalyzer). Merge only when it is green and a reviewer has approved:
```powershell
gh pr merge --squash --delete-branch
```

## 6. Releasing
```powershell
git checkout main
git pull
.\tools\New-PMMRelease.ps1 -CertificateThumbprint <bank code-signing certificate thumbprint>
git tag -a v<version> -m "Release <version>"
git push origin v<version>
gh release create v<version> dist\ProtectMyMachine-<version>.zip dist\SHA256SUMS.txt `
    --title "Protect My Machine <version>" --notes-file CHANGELOG.md
```
Sign on your workstation, never in GitHub Actions: the signing certificate must not be uploaded to GitHub.
Send SHA256SUMS.txt (or confirm the certificate) to Security Operations for the Defender allow indicator.

## 7. Installing from a GitHub release on a machine
```powershell
gh release download v<version> --repo <organisation>/protect-my-machine --dir C:\Temp\PMM
Get-FileHash C:\Temp\PMM\ProtectMyMachine-<version>.zip -Algorithm SHA256   # compare with SHA256SUMS.txt
Unblock-File C:\Temp\PMM\ProtectMyMachine-<version>.zip
```
Then extract and run Register-PMMTasks.ps1 as Administrator, as in the README.

## Notes
- If Defender flags files in your working folder or in a downloaded zip, that is the AMSI behaviour
  described in SECURITY.md. Do not obfuscate the code or switch Defender off; ask Security Operations.
- The workflow only reads and parses the scripts. It never runs them, so it does not need any exclusions.
