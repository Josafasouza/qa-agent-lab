$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

if (-not (Test-Path ".venv")) {
    Write-Host "[QA Agent Lab] Criando ambiente virtual .venv..." -ForegroundColor Cyan
    python -m venv .venv
}

$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
Write-Host "[QA Agent Lab] Instalando dependências leves (requirements.txt)..." -ForegroundColor Cyan
& $VenvPython -m pip install --upgrade pip -q
& $VenvPython -m pip install -r requirements.txt -q

$env:APP_ENV = if ($env:APP_ENV) { $env:APP_ENV } else { "development" }
$env:STATE_BACKEND = if ($env:STATE_BACKEND) { $env:STATE_BACKEND } else { "sqlite" }
$env:LLM_MODE = if ($env:LLM_MODE) { $env:LLM_MODE } else { "local" }

Write-Host "[QA Agent Lab] Subindo console em http://127.0.0.1:8000 (modo offline zero-custo)..." -ForegroundColor Green
& $VenvPython -m uvicorn presentation.api:app --host 127.0.0.1 --port 8000 --reload
