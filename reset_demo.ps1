$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

Write-Host "[DPDP-Proof] Resetting target-app to clean vulnerable baseline..." -ForegroundColor Cyan
python target-app/reset_target.py
Write-Host "[DPDP-Proof] Target-app reset complete." -ForegroundColor Green
