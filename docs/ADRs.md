# Architecture Decision Records (ADRs) & Matriz RACI

## ADR-001 — Tools Determinísticas (MCP) vs. Geração Livre por LLM
- **Contexto:** Mensagens ISO 8583 exigem cálculo exato de bitmap primário de 64 bits, dígitos verificadores Luhn (PAN), Módulo 11 (CPF/CNPJ), BINs homologados e teto operacional em centavos (`DE04`).
- **Decisão:** O LLM (ou intérprete local) gera apenas o plano estruturado e cenários BDD; toda geração de PAN sintético, CPF, mascaramento PCI 6+4 e montagem ISO 8583 reside em funções puras de domínio expostas via MCP determinístico (`infrastructure/mcp_server.py`).
- **Consequência:** Elimina alucinações matemáticas, permite auditoria determinística e desacopla o custo de inferência da validade do protocolo financeiro.

## ADR-002 — Controle HITL e RBAC Fora do Prompt
- **Contexto:** Instruções de aprovação humana descritas apenas no prompt do agente podem ser contornadas por ataques de Prompt Injection.
- **Decisão:** A política de autonomia (`L1_ASSISTED`, `L2_GUARDRAILED`, `L3_AUTONOMOUS_SANDBOX` bloqueado em `HOMOLOG_SHARED`) e a validação RBAC (`QA_LEAD` / `QA_ANALYST` vs. `VIEWER` -> HTTP 403) são impostas em código no domínio/aplicação com checkpoints duráveis em SQLite/Redis (e `interrupt_before` no adaptador LangGraph).
- **Consequência:** Mesmo sob comprometimento textual, nenhum disparo ocorre em homologação compartilhada sem aprovação explícita autenticada.

## ADR-003 — Geração Atômica de DE11_STAN por Terminal
- **Contexto:** Execuções concorrentes de agentes de QA no mesmo terminal (`DE41`) causam colisão de `DE11_STAN` e rejeições `DE39=94` (transação duplicada).
- **Decisão:** Implementar `AtomicStanGeneratorPort` com transações `BEGIN IMMEDIATE` + lock em SQLite (modo local) e Lua Script atômico no Redis (produção), ambos com wrap-around controlado em `999999 -> 000001`.
- **Consequência:** Garante unicidade de STAN sob concorrência e separa claramente falhas do gerador de massa (`BUG_GERADOR_MASSA`) de falhas do sistema sob teste.

## ADR-004 — Auditoria Append-Only com Hash Chaining HMAC SHA-256
- **Contexto:** Ambientes regulados (PCI-DSS / LGPD) requerem evidência não-repudiável de quem gerou massa, aprovou gates HITL e executou testes, sem jamais persistir PAN em texto claro.
- **Decisão:** Implementar `SqliteHmacAuditLogger` encadeando cada registro via `prev_hash` e assinatura `HMAC-SHA256`, mascarando `DE02` antes da gravação e recusando boot em `APP_ENV=production` se `AUDIT_HMAC_SECRET` for fraco ou de exemplo.
- **Consequência:** Qualquer alteração manual no banco é detectada deterministicamente pelo endpoint `/api/audit/verify` (demonstrável sem risco via `/api/audit/tamper-demo`).

---

## Matriz RACI — Governança entre QA, Gestão e IA

| Atividade na Esteira de QA | QA (Analista / Lead) | Gestão / Governança | Agente de IA (Esteira) |
| :--- | :---: | :---: | :---: |
| Interpretação de requisitos + RAG de manuais + Matriz BDD | **A / C** | **I** | **R** |
| Geração determinística de massa sintética e ISO 8583 (MCP) | **A** | **I** | **R** |
| Sanitização LGPD/PCI-DSS e bloqueio de Prompt Injection | **C** | **A** | **R** |
| Aprovação de Gate HITL (`HOMOLOG_SHARED` / `L1` / `L2`) | **R / A** | **C** | **I** |
| Definição de tetos operacionais (`MAX_TRANSACTION_AMOUNT_CENTS`) e RBAC | **C** | **R / A** | **I** |
| Triagem inicial de falhas `DE39` (`00` / `51` / `91` / `94`) | **A** | **I** | **R** |
| Revisão do Golden Dataset, Quality Gate CI/CD e orçamento FinOps | **R** | **A** | **C** |

*Legenda: **R** = Responsible (Executa), **A** = Accountable (Aprova/Responde), **C** = Consulted (Consultado), **I** = Informed (Informado).*
