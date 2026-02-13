param(
  [switch]$SkipVenv
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $SkipVenv) {
  if (-not (Test-Path ".venv")) {
    python -m venv .venv
  }
  .\.venv\Scripts\python -m pip install --upgrade pip
  .\.venv\Scripts\python -m pip install -e .\sdk\py -r .\sdk\py\requirements-dev.txt
}

pnpm --dir .\sdk\ts install
pnpm --dir .\sdk\ts test
.\.venv\Scripts\python -m pytest -q .\sdk\py
.\.venv\Scripts\python .\tests\scripts\generate_vectors.py
.\.venv\Scripts\python .\tests\scripts\crosscheck.py
.\.venv\Scripts\python .\demo\three_agent_roundtrip\run_demo.py

Write-Host ""
Write-Host "ACCEPTANCE: OK"
