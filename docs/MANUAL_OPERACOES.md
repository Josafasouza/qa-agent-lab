# Manual de Operações & Glossário Técnico — QA Agent Lab

> **Runbook Operacional** para a esteira agêntica de QA em meios de pagamento (**ATM / POS / PDV**).  
> **Copyright © 2026 Josafá de Pinho Souza** — Licença MIT.

## Índice Rápido
1. [Bootstrap, Saúde e Ciclo de Vida](#1-bootstrap-saúde-e-ciclo-de-vida)
2. [Esteira Agêntica e Triagem ISO 8583](#2-esteira-agêntica-e-triagem-iso-8583)
3. [Governança HITL, RBAC e Resiliência](#3-governança-hitl-rbac-e-resiliência)
4. [Segurança LGPD/PCI e Auditoria HMAC](#4-segurança-lgpdpci-e-auditoria-hmac)
5. [Evals, Quality Gate e CI/CD](#5-evals-quality-gate-e-cicd)
6. [Observabilidade (Prometheus/Grafana) e FinOps](#6-observabilidade-prometheusgrafana-e-finops)
7. [Troubleshooting Rápido](#7-troubleshooting-rápido)
8. [Glossário Técnico Integrado](#8-glossário-técnico-integrado)

---

## 1. Bootstrap, Saúde e Ciclo de Vida

A stack sobe via Docker Compose com [`STATE_BACKEND="redis"`](#checkpoint-redis) fixado em `docker-compose.yml`:

```powershell
docker compose up -d
docker compose ps
curl.exe -fsS http://localhost:8000/api/health
curl.exe -fsS http://localhost:8000/api/ready
```

Para encerrar preservando checkpoints no Redis, auditoria HMAC no SQLite e painéis no Grafana (sem `-v`):

```powershell
docker compose down
```

---

## 2. Esteira Agêntica e Triagem ISO 8583

Separação entre raciocínio probabilístico ([RAG](#rag) / BDD) e execução determinística ([ISO 8583](#iso-8583), [MTI](#mti-0200--0400), [DE11 STAN](#de11-stan) e triagem [DE39](#de39-response-code)).

**Exemplo — PDV Estorno MTI 0400 em Sandbox ([Autonomia L3](#autonomia-l2--l3)):**

```powershell
$body = @{
  requirement_text = "Testar estorno MTI 0400 no PDV TEF no valor de R$ 89,90."
  channel          = "PDV"
  environment      = "SANDBOX"
  autonomy_level   = "L3_AUTONOMOUS_SANDBOX"
  failure_scenario = "NONE"
  actor_id         = "josafa.qa"
  actor_role       = "QA_ANALYST"
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "http://localhost:8000/api/runs" `
  -ContentType "application/json; charset=utf-8" -Body ([Text.Encoding]::UTF8.GetBytes($body))
```

---

## 3. Governança HITL, RBAC e Resiliência

Em `HOMOLOG_SHARED` + [`L2_GUARDRAILED`](#autonomia-l2--l3), a execução pausa em `AWAITING_HITL` com estado salvo no [Redis](#checkpoint-redis):

1. Dispare o preset POS em `http://localhost:8000` e anote o `run_id`.
2. Tente aprovar como `VIEWER` → bloqueio [RBAC](#rbac) com **`HTTP 403`**.
3. Reinicie a API (`docker compose restart qa-lab-app`) para validar persistência pós-queda.
4. Aprove como `QA_LEAD` → retorno **`HTTP 200`** e conclusão da transação.

---

## 4. Segurança LGPD/PCI e Auditoria HMAC

O AI Gateway aplica validação [Luhn & Módulo 11](#luhn--módulo-11), mascaramento [PAN 6+4](#de02--pan-64), defesa contra [Prompt Injection](#prompt-injection) e encadeamento [HMAC SHA-256](#hmac-sha-256-hash-chaining).

```powershell
# Sanitização PII/PCI preservando número de pedido não-Luhn
Invoke-RestMethod -Method Post -Uri "http://localhost:8000/api/security/test" `
  -ContentType "application/json" `
  -Body '{"text":"Pedido 12345678901234 CPF 123.456.789-09 cartao 4111111111111111"}'

# Integridade da cadeia oficial e demonstração isolada de adulteração
curl.exe -fsS http://localhost:8000/api/audit/verify
curl.exe -fsS -X POST http://localhost:8000/api/audit/tamper-demo
```

---

## 5. Evals, Quality Gate e CI/CD

Validação local idêntica ao `.github/workflows/ci.yml` (14 testes + [Golden Dataset](#golden-dataset--evals) 10/10):

```powershell
$env:APP_ENV="test"; $env:STATE_BACKEND="sqlite"; $env:LLM_MODE="local"
python -m compileall -q domain application infrastructure presentation tests
python -m unittest discover -s tests -v
```

---

## 6. Observabilidade (Prometheus/Grafana) e FinOps

- **Métricas brutas:** `http://localhost:8000/metrics`
- **Prometheus:** `http://localhost:9090`
- **Grafana (6 painéis, refresh 10s):** `http://localhost:3000/d/qa-agent-lab-overview/qa-agent-lab-e28094-atm-pos-pdv-observability?orgId=1&refresh=10s`

Acompanhe latência `p95`, decisões RBAC, bloqueios de segurança, triagem `DE39` e [FinOps de LLMs](#finops-de-llms).

---

## 7. Troubleshooting Rápido

| Sintoma | Causa Provável | Ação |
| :--- | :--- | :--- |
| Grafana vazio após restart | Contadores Prometheus em memória zeram no reinício | Mudar janela para `Last 5 minutes` e gerar novas execuções |
| Mudança não reflete na UI | Imagem Docker antiga ou cache | `docker compose up --build -d qa-lab-app` e `Ctrl+F5` |
| `HTTP 403` no HITL | Perfil `VIEWER` sem permissão | Aprovar com perfil `QA_LEAD` |

---

## 8. Glossário Técnico Integrado

### Meios de Pagamento
- #### ISO 8583
  Padrão internacional de mensageria financeira para cartões em canais ATM, POS e PDV (TEF).
- #### MTI (0200 / 0400)
  *Message Type Indicator*: `0200` (requisição financeira) e `0400` (estorno/reversão).
- #### DE02 / PAN 6+4
  Número do cartão mascarado (6 primeiros + 4 últimos dígitos) em conformidade PCI-DSS.
- #### DE11 (STAN)
  *Systems Trace Audit Number*: sequencial atômico de 6 dígitos por terminal (`DE41`) no Redis.
- #### DE39 (Response Code)
  Código de retorno da autorização: `00` (Aprovada), `51` (Saldo Insuficiente), `91` (Timeout/Indisponível), `94` (Duplicada).
- #### Luhn & Módulo 11
  Validação matemática de PAN, CPF e CNPJ (inclusive alfanumérico) para gerar massas sintéticas e evitar falsos positivos.

### IA Agêntica & Qualidade
- #### RAG
  *Retrieval-Augmented Generation* sobre os 10 chunks da base normativa do laboratório.
- #### Autonomia L2 / L3
  `L2_GUARDRAILED` exige aprovação humana ([HITL](#hitl)) em homologação; `L3_AUTONOMOUS_SANDBOX` executa autonomamente em sandbox.
- #### HITL
  *Human-in-the-Loop*: pausa obrigatória (`AWAITING_HITL`) com validação humana no backend.
- #### Golden Dataset & Evals
  Suíte determinística de 10 casos que compõe o Quality Gate no CI/CD.
- #### FinOps de LLMs
  Monitoramento de tokens por modo, cache hit e projeção de custo mensal (USD/BRL).

### Segurança & SRE
- #### RBAC
  Controle de acesso baseado em papéis (`VIEWER` bloqueado com HTTP 403; `QA_LEAD` aprova HITL).
- #### Prompt Injection
  Tentativa de subverter instruções do agente; bloqueada com `BLOCKED_SECURITY` antes da geração ISO.
- #### HMAC SHA-256 (Hash Chaining)
  Encadeamento criptográfico da trilha de auditoria a partir de `GENESIS` para detecção de adulteração.
- #### Checkpoint (Redis)
  Persistência externa do estado da execução agêntica, sobrevivendo a reinícios do container da API.
