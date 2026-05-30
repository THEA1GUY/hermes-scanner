# Hermes Scanner - One-command setup for Windows
# Usage: powershell -ExecutionPolicy Bypass -File setup.ps1

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host ""
Write-Host "=== Hermes Downloads Scanner Setup ===" -ForegroundColor Cyan
Write-Host ""

# 1. Check Python
try {
    $pyVersion = python --version 2>&1
    Write-Host "[OK] Python found: $pyVersion" -ForegroundColor Green
} catch {
    Write-Host "[ERROR] Python not found. Install from https://python.org" -ForegroundColor Red
    exit 1
}

# 2. Install dependencies
Write-Host "Installing dependencies..."
pip install -r "$scriptDir\requirements.txt" -q
Write-Host "[OK] Dependencies installed" -ForegroundColor Green

# 3. Collect API keys
Write-Host ""
Write-Host "API Key Setup" -ForegroundColor Yellow
Write-Host "Get your free key at: https://platform.deepseek.com"
$deepseekKey = Read-Host "  Enter DEEPSEEK_API_KEY (or press Enter to skip)"

$vtKey = Read-Host "  Enter VIRUSTOTAL_API_KEY for hash lookups (optional, Enter to skip)"

# 4. Save to user environment (permanent)
if ($deepseekKey) {
    [System.Environment]::SetEnvironmentVariable("DEEPSEEK_API_KEY", $deepseekKey, "User")
    [System.Environment]::SetEnvironmentVariable("SCANNER_MODEL", "deepseek-chat", "User")
    Write-Host "[OK] DeepSeek API key saved" -ForegroundColor Green
}

if ($vtKey) {
    [System.Environment]::SetEnvironmentVariable("VIRUSTOTAL_API_KEY", $vtKey, "User")
    Write-Host "[OK] VirusTotal API key saved" -ForegroundColor Green
}

# 5. Create wrapper script (reads from env, no hardcoded keys)
$pythonExe  = (python -c "import sys; print(sys.executable)")
$scannerPath = "$scriptDir\downloads_scanner.py"
$logPath    = "$scriptDir\.downloads_scanner\logs\scanner.log"
New-Item -ItemType Directory -Force -Path "$scriptDir\.downloads_scanner\logs" | Out-Null

$wrapper = @"
`$env:DEEPSEEK_API_KEY    = [System.Environment]::GetEnvironmentVariable('DEEPSEEK_API_KEY',    'User')
`$env:SCANNER_MODEL       = [System.Environment]::GetEnvironmentVariable('SCANNER_MODEL',       'User')
`$env:VIRUSTOTAL_API_KEY  = [System.Environment]::GetEnvironmentVariable('VIRUSTOTAL_API_KEY',  'User')
& '$pythonExe' '$scannerPath' >> '$logPath' 2>&1
"@
$wrapperPath = "$scriptDir\run_scanner.ps1"
$wrapper | Set-Content $wrapperPath -Encoding UTF8

# 6. Register Windows Task Scheduler (every 5 minutes)
$taskName = "HermesDownloadsScanner"
schtasks /Delete /TN $taskName /F 2>$null | Out-Null
schtasks /Create /TN $taskName /F `
    /SC MINUTE /MO 5 `
    /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$wrapperPath`"" `
    /RL LIMITED | Out-Null

Write-Host "[OK] Task Scheduler registered (every 5 minutes)" -ForegroundColor Green

# 7. Baseline existing Downloads files (no alerts for old files)
$env:DEEPSEEK_API_KEY   = $deepseekKey
$env:SCANNER_MODEL      = "deepseek-chat"
python "$scannerPath"
Write-Host "[OK] Downloads folder baselined" -ForegroundColor Green

Write-Host ""
Write-Host "Setup complete! Hermes is now watching your Downloads folder." -ForegroundColor Cyan
Write-Host "Logs: $logPath"
Write-Host ""
