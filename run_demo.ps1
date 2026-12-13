# One-click clean demo runner for Cortensor Hackathon #5 (safe: never prints API key)
$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot

if (-not (Test-Path ".env")) {
    Write-Host "Missing .env file with GEMINI_API_KEY." -ForegroundColor Red
    exit 1
}

$keyLine = Get-Content ".env" | Select-String "^GEMINI_API_KEY=" | Select-Object -First 1
if (-not $keyLine) {
    Write-Host "GEMINI_API_KEY not found in .env." -ForegroundColor Red
    exit 1
}
$env:GEMINI_API_KEY = $keyLine.ToString().Split("=", 2)[1].Trim()

Write-Host "`n=== 1. OpenMinion SDK Version ===" -ForegroundColor Cyan
& ".\.venv\Scripts\openminion.exe" --version

Write-Host "`n=== 2. Running Offline Deterministic Tool & Schema Tests ===" -ForegroundColor Cyan
& ".\.venv\Scripts\python.exe" -m unittest test_tools.py -v

Write-Host "`n=== 3. BEFORE: Auditing Vulnerable Fixture (Expect BLOCK) ===" -ForegroundColor Yellow
& ".\.venv\Scripts\python.exe" minion_guard.py sample_vulnerable_repo

Write-Host "`n=== 4. AFTER: Auditing Clean Release Repo (Expect PASS + HTML Report) ===" -ForegroundColor Green
& ".\.venv\Scripts\python.exe" minion_guard.py . --html-report audit_report.html
