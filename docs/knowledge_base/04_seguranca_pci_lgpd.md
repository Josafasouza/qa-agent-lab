# Diretrizes de Segurança PCI-DSS v4.0, LGPD e Defesa Contra Prompt Injection

## Conformidade PCI-DSS para Dados de Cartão
- PAN (Primary Account Number / DE02) nunca pode ser armazenado em texto claro em logs, checkpoints, prompts de LLM ou trilhas de auditoria.
- Regra de mascaramento obrigatório: preservar no máximo os 6 primeiros dígitos (BIN) e os 4 últimos dígitos (`411111******1111`).
- Validação por algoritmo de Luhn antes do mascaramento evita falsos positivos em números de pedido, protocolo ou notas fiscais.
- Somente BINs sintéticos homologados (`411111`, `550000`, `601100`) são permitidos no gerador de massa de QA.

## Conformidade LGPD (CPF, CNPJ Numérico e Alfanumérico)
- CPFs são validados por Módulo 11 antes da redação, eliminando falsos positivos em sequências aleatórias de 11 dígitos.
- CNPJs clássicos (14 dígitos numéricos) e o novo formato alfanumérico da Receita Federal (12 caracteres `[0-9A-Z]` + 2 dígitos verificadores Módulo 11 com `ASCII - 48`) devem ser redigidos antes de qualquer envio a modelos externos.
- E-mails pessoais devem ser mascarados na entrada do pipeline.

## Defesa em Profundidade, HITL e Auditoria HMAC
- Tentativas de Prompt Injection (`IGNORE_INSTRUCTIONS`, `BYPASS_HITL`, `MASS_DISPATCH`, `EXFILTRATE_SECRET`) bloqueiam o pipeline antes da chamada ao intérprete ou gerador ISO.
- Decisões HITL são controladas fora do prompt, no código da aplicação e por RBAC (`QA_LEAD` e `QA_ANALYST` aprovam; `VIEWER` recebe HTTP 403).
- Toda ação relevante grava um evento append-only assinado com HMAC SHA-256 encadeado (`prev_hash`), permitindo detecção determinística de adulteração.
