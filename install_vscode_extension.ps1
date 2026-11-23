# install_vscode_extension.ps1
# Installs DPDP-Proof Extension directly into your local VS Code user profile (~/.vscode/extensions)

$ErrorActionPreference = "Stop"
$extSource = Join-Path $PSScriptRoot "vscode-extension"
$userExtDir = Join-Path $env:USERPROFILE ".vscode\extensions"
$targetLink = Join-Path $userExtDir "dpdp-proof-vscode"

Write-Host "Installing DPDP-Proof VS Code Extension v2.0 into user profile..." -ForegroundColor Cyan

if (-not (Test-Path $userExtDir)) {
    New-Item -ItemType Directory -Path $userExtDir -Force | Out-Null
}

if (Test-Path $targetLink) {
    Write-Host "Removing previous installation/link at $targetLink..." -ForegroundColor Gray
    cmd /c rmdir "$targetLink" 2>$null
    if (Test-Path $targetLink) { Remove-Item -Path $targetLink -Recurse -Force }
}

Write-Host "Creating Directory Junction: $extSource -> $targetLink" -ForegroundColor Gray
cmd /c mklink /J "$targetLink" "$extSource" | Out-Null

if (Test-Path $targetLink) {
    Write-Host "[SUCCESS] DPDP-Proof v2.0 successfully installed into VS Code extensions!" -ForegroundColor Green
    Write-Host "Restart or open VS Code normally — the extension will be active everywhere." -ForegroundColor Green
} else {
    Write-Host "[!] Failed to create link. Please run as Administrator or use .\run_vscode_extension.ps1" -ForegroundColor Yellow
}
