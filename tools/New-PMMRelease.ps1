#Requires -Version 5.1
<#
.SYNOPSIS
    Builds a release package of Protect My Machine from a Git working copy.
.DESCRIPTION
    1. Checks that every script parses.
    2. Optionally signs every .ps1/.psm1 with a code-signing certificate from the certificate store.
    3. Writes SHA256SUMS.txt (hashes for the Defender allow indicator and for deployment checks).
    4. Creates dist\ProtectMyMachine-<version>.zip.
    Run from the repository root in Windows PowerShell.
.PARAMETER CertificateThumbprint
    Thumbprint of the code-signing certificate in Cert:\CurrentUser\My or Cert:\LocalMachine\My.
.PARAMETER TimestampServer
    RFC 3161 timestamp server, so signatures stay valid after the certificate expires.
    Replace with the bank's PKI timestamp service if one exists.
.EXAMPLE
    .\tools\New-PMMRelease.ps1 -CertificateThumbprint 0123456789ABCDEF0123456789ABCDEF01234567
#>
[CmdletBinding()]
param(
    [string]$CertificateThumbprint,
    [string]$TimestampServer = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'
$root    = Split-Path -Parent $PSScriptRoot
$version = (Get-Content (Join-Path $root 'VERSION') -TotalCount 1).Trim()
$dist    = Join-Path $root 'dist'
$stage   = Join-Path $dist 'ProtectMyMachine'
Write-Host "Building Protect My Machine $version" -ForegroundColor Cyan

# 1. Parse check
$bad = @()
foreach ($f in Get-ChildItem (Join-Path $root 'Scripts') -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1' }) {
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
    if ($errors) { $bad += "$($f.Name): $($errors[0].Message) (line $($errors[0].Extent.StartLineNumber))" }
}
if ($bad) { $bad | ForEach-Object { Write-Host "  PARSE ERROR $_" -ForegroundColor Red }; throw 'Fix the parse errors before releasing.' }
Write-Host '  All scripts parse.'

# 2. Stage a clean copy (only what is deployed)
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null
foreach ($item in 'Scripts', 'Config', 'README.md', 'CHANGELOG.md', 'SECURITY.md', 'VERSION') {
    Copy-Item (Join-Path $root $item) -Destination $stage -Recurse
}
Remove-Item (Join-Path $stage 'Config\settings.local.json') -ErrorAction SilentlyContinue

# 3. Sign
$files = Get-ChildItem $stage -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1' }
if ($CertificateThumbprint) {
    $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert |
            Where-Object Thumbprint -eq $CertificateThumbprint | Select-Object -First 1
    if (-not $cert) { throw "Code-signing certificate $CertificateThumbprint not found." }
    foreach ($f in $files) {
        $sig = Set-AuthenticodeSignature -FilePath $f.FullName -Certificate $cert -TimestampServer $TimestampServer -HashAlgorithm SHA256
        if ($sig.Status -ne 'Valid') { throw "Signing failed for $($f.Name): $($sig.StatusMessage)" }
    }
    Write-Host "  Signed $($files.Count) files with $($cert.Subject)."
} else {
    Write-Host '  Not signed (no -CertificateThumbprint). Use only for testing.' -ForegroundColor Yellow
}

# 4. Hashes (after signing - the signature changes the hash)
$sums = Get-ChildItem $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash, $_.FullName.Substring($stage.Length + 1)
}
$sums | Set-Content (Join-Path $stage 'SHA256SUMS.txt') -Encoding ASCII
Write-Host '  Wrote SHA256SUMS.txt'

# 5. Zip
$zip = Join-Path $dist "ProtectMyMachine-$version.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $stage -DestinationPath $zip
Write-Host "Done: $zip" -ForegroundColor Green
Write-Host 'Give SHA256SUMS.txt (or the certificate) to Security Operations for the Defender allow indicator.'
