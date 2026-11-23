# run_antigravity_ide.ps1
# One-click launcher to test DPDP-Proof directly in Antigravity IDE

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$extPath = Join-Path $root "vscode-extension"
$targetPath = Join-Path $root "target-app"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   DPDP-PROOF ANTIGRAVITY IDE EXTENSION LAUNCHER          " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Extension Source : $extPath" -ForegroundColor Gray
Write-Host "Target Workspace : $targetPath" -ForegroundColor Gray
Write-Host ""

$ideCmd = Get-Command antigravity-ide -ErrorAction SilentlyContinue
if (-not $ideCmd) {
    # Check default install path
    $candidate = "C:\Users\pintu\AppData\Local\Programs\Antigravity IDE\Antigravity IDE.exe"
    if (Test-Path $candidate) {
        $ideCmd = $candidate
    }
}

if ($ideCmd) {
    Write-Host "[+] Launching Antigravity IDE with DPDP-Proof Guardrail..." -ForegroundColor Green
    Start-Process $ideCmd -ArgumentList "--extensionDevelopmentPath=`"$extPath`"", "`"$targetPath`""
    Write-Host "[OK] Antigravity IDE test window launched!" -ForegroundColor Green
} else {
    Write-Host "[!] Could not locate Antigravity IDE executable automatically." -ForegroundColor Yellow
    Write-Host "Please open Antigravity IDE and run 'Developer: Reload Window' (Ctrl+Shift+P)." -ForegroundColor Gray
}
Write-Host "==========================================================" -ForegroundColor Cyan
