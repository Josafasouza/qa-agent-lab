# Protocolo de Desfazimento e Estorno (MTI 0400)

## Quando Disparar MTI 0400 (Reversal)
O desfazimento ISO 8583 (`MTI = 0400`) deve ser gerado automaticamente em testes de resiliência sempre que:
1. Uma transação financeira (`0200`) ou pré-autorização (`0100`) sofre timeout de resposta (`DE39 = 91`) antes da confirmação no terminal ATM, POS ou PDV.
2. O dispensador de notas do ATM falha mecanicamente após a aprovação online.
3. O PDV cancela o cupom fiscal antes da finalização TEF.

## Requisitos de Idempotência e Consistência
- O `DE11_STAN` e o `DE41_TERMINAL_ID` permitem rastrear a transação original na conciliação e evitar duplicidade (`DE39 = 94`).
- O valor enviado em `DE04` deve corresponder exatamente ao valor em centavos da transação original e respeitar o teto operacional `MAX_TRANSACTION_AMOUNT_CENTS`.
- Em ambiente `HOMOLOG_SHARED`, qualquer cenário de estorno ou disparo em lote exige revisão no Gate HITL (Human-in-the-Loop) por `QA_ANALYST` ou `QA_LEAD`.
