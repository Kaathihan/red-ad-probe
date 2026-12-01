$ErrorActionPreference = "Stop"

$OutDir = Join-Path $env:TEMP "red-ad-probe-demo"
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Path $OutDir | Out-Null

& .venv\Scripts\red-ad-probe.exe init-sample --out (Join-Path $OutDir "tenant-posture.json")
& .venv\Scripts\red-ad-probe.exe probe-tenant `
  --input (Join-Path $OutDir "tenant-posture.json") `
  --md (Join-Path $OutDir "sample-probe-report.md") `
  --json (Join-Path $OutDir "sample-probe-report.json")

Write-Host ""
Write-Host "Demo outputs written to: $OutDir"
