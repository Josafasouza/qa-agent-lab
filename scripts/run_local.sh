#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

if [ ! -d ".venv" ]; then
  echo "[QA Agent Lab] Criando ambiente virtual .venv..."
  python3 -m venv .venv
fi

source .venv/bin/activate
echo "[QA Agent Lab] Instalando dependências leves (requirements.txt)..."
pip install --upgrade pip -q
pip install -r requirements.txt -q

export APP_ENV="${APP_ENV:-development}"
export STATE_BACKEND="${STATE_BACKEND:-sqlite}"
export LLM_MODE="${LLM_MODE:-local}"

echo "[QA Agent Lab] Subindo console em http://127.0.0.1:8000 (modo offline zero-custo)..."
exec uvicorn presentation.api:app --host 127.0.0.1 --port 8000 --reload
