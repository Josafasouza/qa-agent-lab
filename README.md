# QA Agent Lab — Console de Treinamento (ATM / POS / PDV)

[![QA Agent Lab CI](https://github.com/Josafasouza/qa-agent-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Josafasouza/qa-agent-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Architecture](https://img.shields.io/badge/Clean%20Architecture-ISO%208583%20%7C%20HITL%20%7C%20HMAC-22c55e)

Aplicação de referência pronta para produção, construída em **Clean Architecture estrita** (`domain/`, `application/`, `infrastructure/`, `presentation/`), demonstrando na prática os **6 laboratórios** de uma esteira agêntica de QA para meios de pagamento.

## Destaques Arquiteturais
- **Modo padrão offline e zero-custo:** `STATE_BACKEND=sqlite` e `LLM_MODE=local` (sem chaves externas obrigatórias).
- **Composição sobre Herança:** contratos isolados via `typing.Protocol` (`domain/ports.py`) e injeção centralizada no Composition Root (`presentation/container.py`).
- **6 Laboratórios Integrados:**
  1. **Lab 1:** PAN Luhn (BINs `411111`, `550000`, `601100`), mascaramento PCI 6+4, CPF Módulo 11, ISO 8583 com bitmap primário hexadecimal, STAN atômico (`SQLite`/`Redis`) e servidor FastMCP (`infrastructure/mcp_server.py`).
  2. **Lab 2:** Orquestrador 4 estágios, níveis de autonomia (`L1_ASSISTED`, `L2_GUARDRAILED`, `L3_AUTONOMOUS_SANDBOX`), checkpoints persistentes, RBAC estrito no Gate HITL (`VIEWER` -> HTTP 403), adaptador opcional LangGraph e simulador DE39 (`00`, `51`, `91`, `94`).
  3. **Lab 3:** Base RAG local em `docs/knowledge_base/`, retriever lexical BM25 em Python puro e intérpretes desacoplados (`RuleBasedRequirementInterpreter` e `OpenAiCompatibleInterpreter`) com saída Pydantic + matriz BDD/Gherkin.
  4. **Lab 4:** Sanitização LGPD/PCI (PAN Luhn, CPF Módulo 11, CNPJ numérico e alfanumérico Módulo 11, e-mails), defesa contra Prompt Injection, adaptador opcional Microsoft Presidio e auditoria append-only HMAC SHA-256 com hash chaining + demonstração isolada de adulteração.
  5. **Lab 5:** Golden Dataset de 10 casos (`POST /api/evals/run`), Quality Gate determinístico, `evals/promptfooconfig.yaml` e pipeline CI em `.github/workflows/ci.yml`.
  6. **Lab 6:** Métricas Prometheus (`/metrics`), dashboard Grafana provisionado automaticamente, calculadora FinOps USD/BRL e Console Web interativo em `presentation/static/index.html` (zero CDNs, renderização XSS-safe).

## Execução Local (Modo Offline Zero-Custo)

### Windows 11 (PowerShell)
```powershell
.\scripts\run_local.ps1
```

### Linux / WSL2
```bash
chmod +x scripts/run_local.sh
./scripts/run_local.sh
```

Acesse:
- Console Web: `http://127.0.0.1:8000`
- Swagger UI: `http://127.0.0.1:8000/docs`
- Métricas Prometheus: `http://127.0.0.1:8000/metrics`

## Execução com Docker Compose (App + Redis + Prometheus + Grafana)
```bash
cp .env.example .env
docker compose up --build
```
- Console Web: `http://localhost:8000`
- Prometheus: `http://localhost:9090`
- Grafana: `http://localhost:3000` (credenciais definidas no `.env`)

## Ativação de Adaptadores de Produção (Opcional)
Instale as dependências opcionais somente quando desejar habilitar Redis, LLMs externos, LangGraph, FastMCP ou Microsoft Presidio:
```bash
pip install -r requirements-ai.txt
```
E ajuste as variáveis no `.env` (`STATE_BACKEND=redis`, `LLM_MODE=openai|azure|litellm|ollama`, `ENABLE_PRESIDIO=true`, `ENABLE_LANGGRAPH=true`).

> **Hardening em Produção:** com `APP_ENV=production`, a aplicação recusa iniciar caso `AUDIT_HMAC_SECRET` tenha menos de 32 caracteres ou contenha marcadores de exemplo.

## Validação e Testes Automatizados
```bash
python -m compileall -q domain application infrastructure presentation tests
python -m unittest discover -s tests -v
```

---

## Manual de Operações e Glossário

Consulte o guia passo a passo completo com exemplos e glossário técnico integrado em [docs/MANUAL_OPERACOES.md](docs/MANUAL_OPERACOES.md).

## Autoria e Direitos Autorais

**Copyright © 2026 Josafá de Pinho Souza.**

Projeto arquitetado e desenvolvido por **Josafá de Pinho Souza** ([GitHub](https://github.com/Josafasouza) | [LinkedIn](https://www.linkedin.com/in/josafa/)).
Distribuído sob a licença MIT — consulte o arquivo [LICENSE](LICENSE) para mais detalhes.
