# run_vscode_extension.ps1
# One-click launcher to test DPDP-Proof VS Code Extension v2.0

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$extPath = Join-Path $root "vscode-extension"
$targetPath = Join-Path $root "target-app"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   DPDP-PROOF VS CODE EXTENSION v2.0 TEST LAUNCHER        " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Extension Source : $extPath" -ForegroundColor Gray
Write-Host "Target Workspace : $targetPath" -ForegroundColor Gray
Write-Host ""

# Check for VS Code CLI
$codeCmd = Get-Command code -ErrorAction SilentlyContinue
if (-not $codeCmd) {
    Write-Host "[!] VS Code CLI ('code') was not found in PATH." -ForegroundColor Yellow
    Write-Host "    To install: Open VS Code -> Press Ctrl+Shift+P -> Type 'Shell Command: Install code command in PATH'" -ForegroundColor Gray
    Write-Host ""
    Write-Host "Alternative: Open '$root' in VS Code and press F5!" -ForegroundColor Green
    exit 1
}

Write-Host "[+] Launching Extension Development Host with target-app preloaded..." -ForegroundColor Green
Start-Process "code" -ArgumentList "--extensionDevelopmentPath=`"$extPath`"", "`"$targetPath`""

Write-Host "[OK] Test window launched!" -ForegroundColor Green
Write-Host ""
Write-Host "In the new VS Code window:" -ForegroundColor Yellow
Write-Host "1. Look at the Activity Bar on the left: Click the Shield icon ('DPDP-Proof Guardrail')"
Write-Host "2. See the Live SVG Source-to-Sink Data Flow Mini-Map and PBOM field inventory"
Write-Host "3. Open 'backend/main.py': See inline ghost annotations & CodeLens above KYC route and logger"
Write-Host "4. Hover over 'payload.aadhaar' or 'logger.info': Read the DPDP S.8(5) statutory citation"
Write-Host "5. Click 'Apply Fix' or 'Preview Diff' to see side-by-side remediation!"
Write-Host "==========================================================" -ForegroundColor Cyan
