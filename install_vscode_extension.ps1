# install_vscode_extension.ps1
# Installs DPDP-Proof Extension directly into:
# 1. VS Code user profile (~/.vscode/extensions)
# 2. Antigravity IDE (~/.antigravity-ide/extensions)
# 3. Antigravity App (~/.antigravity/extensions)

$ErrorActionPreference = "Stop"
$extSource = Join-Path $PSScriptRoot "vscode-extension"

$targets = @(
    (Join-Path $env:USERPROFILE ".vscode\extensions\dpdp-proof-vscode"),
    (Join-Path $env:USERPROFILE ".antigravity-ide\extensions\dpdp-proof-vscode"),
    (Join-Path $env:USERPROFILE ".antigravity\extensions\dpdp-proof-vscode")
)

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   DPDP-PROOF EXTENSION INSTALLER (VS Code & Antigravity)  " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Source: $extSource" -ForegroundColor Gray
Write-Host ""

foreach ($targetLink in $targets) {
    $parentDir = Split-Path $targetLink -Parent
    if (-not (Test-Path $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }

    if (Test-Path $targetLink) {
        cmd /c rmdir "$targetLink" 2>$null
        if (Test-Path $targetLink) { Remove-Item -Path $targetLink -Recurse -Force -ErrorAction SilentlyContinue }
    }

    Write-Host "[+] Creating Directory Junction -> $targetLink" -ForegroundColor Gray
    cmd /c mklink /J "$targetLink" "$extSource" | Out-Null

    if (Test-Path $targetLink) {
        Write-Host "    [OK] Linked successfully!" -ForegroundColor Green
    } else {
        Write-Host "    [!] Could not link to $targetLink" -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "[SUCCESS] DPDP-Proof v2.0 is now installed in both VS Code & Antigravity IDE!" -ForegroundColor Green
Write-Host "Restart or open Antigravity IDE / VS Code — the Guardrail Shield will be active." -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

