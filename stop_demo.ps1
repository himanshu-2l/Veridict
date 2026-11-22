$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PidFile = Join-Path $RootDir ".demo_pids.json"

Write-Host "[DPDP-Proof] Stopping demo services..." -ForegroundColor Yellow

if (Test-Path $PidFile) {
    $Pids = Get-Content $PidFile -Raw | ConvertFrom-Json
    foreach ($prop in $Pids.PSObject.Properties) {
        $procId = $prop.Value
        try {
            Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
            Write-Host "  Stopped $($prop.Name) (PID $procId)"
        } catch {}
    }
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
}

# Clean up any lingering processes bound to demo ports 8000, 8080, 5173
foreach ($port in @(8000, 8080, 5173)) {
    $conns = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    foreach ($c in $conns) {
        try {
            Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue
        } catch {}
    }
}

Write-Host "[DPDP-Proof] All demo services stopped." -ForegroundColor Green
