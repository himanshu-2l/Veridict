$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

Write-Host "[DPDP-Proof] Starting native stage demo services..." -ForegroundColor Cyan

# Ensure clean vulnerable target-app state before launch
python target-app/reset_target.py | Out-Null

$PidFile = Join-Path $RootDir ".demo_pids.json"
$Pids = @{}

$p8000 = Start-Process -FilePath "python" -ArgumentList "-m", "uvicorn", "backend.main:app", "--app-dir", "target-app", "--host", "127.0.0.1", "--port", "8000", "--reload", "--reload-dir", "target-app/backend" -PassThru -WindowStyle Hidden
$Pids["target_app"] = $p8000.Id

$p8080 = Start-Process -FilePath "python" -ArgumentList "-m", "uvicorn", "engine.main:app", "--host", "127.0.0.1", "--port", "8080" -PassThru -WindowStyle Hidden
$Pids["engine"] = $p8080.Id

$DashboardDir = Join-Path $RootDir "dashboard"
$p5173 = Start-Process -FilePath "cmd.exe" -ArgumentList "/c", "npm run dev -- --port 5173" -WorkingDirectory $DashboardDir -PassThru -WindowStyle Hidden
$Pids["dashboard"] = $p5173.Id

$Pids | ConvertTo-Json | Set-Content -Path $PidFile -Encoding UTF8

# Fast health poll (<3s)
$Deadline = (Get-Date).AddSeconds(12)
while ((Get-Date) -lt $Deadline) {
    try {
        $r1 = Invoke-WebRequest -Uri "http://127.0.0.1:8000/health" -UseBasicParsing -TimeoutSec 1
        $r2 = Invoke-WebRequest -Uri "http://127.0.0.1:8080/health" -UseBasicParsing -TimeoutSec 1
        if ($r1.StatusCode -eq 200 -and $r2.StatusCode -eq 200) {
            break
        }
    } catch {
        Start-Sleep -Milliseconds 300
    }
}

Write-Host "  Target App (:8000) -> http://127.0.0.1:8000/docs (PID $($p8000.Id))" -ForegroundColor Green
Write-Host "  Engine API (:8080) -> http://127.0.0.1:8080/docs (PID $($p8080.Id))" -ForegroundColor Green
Write-Host "  Dashboard  (:5173) -> http://localhost:5173/" -ForegroundColor Green
Write-Host "Run .\stop_demo.ps1 to stop all services." -ForegroundColor DarkGray
