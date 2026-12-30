# Guia ISO 8583: Bitmap Primário e Códigos de Resposta DE39

## Estrutura Determinística ISO 8583
Mensagens financeiras em testes de QA nunca devem ser montadas por geração livre de LLM. O builder determinístico calcula o bitmap primário hexadecimal de 64 bits onde cada bit `k` (1 a 64) corresponde ao Data Element `DEk`.
- Campos mínimos do laboratório: DE02 (PAN mascarado em logs), DE03 (Processing Code), DE04 (Amount em 12 dígitos/centavos), DE07 (MMDDhhmmss UTC), DE11 (STAN de 6 dígitos atômico por terminal), DE14 (Expiração YYMM), DE22 (POS Entry Mode), DE41 (Terminal ID de 8 posições) e DE49 (`986` para Real Brasileiro BRL).

## Matriz de Códigos DE39 e Triagem Automatizada
- `DE39 = 00` (Aprovada): Classificação `SUCESSO`. Autorização concluída normalmente.
- `DE39 = 51` (Fundos insuficientes): Classificação `MASSA_SEM_SALDO`. Indica que o cartão ou conta de teste ficou sem saldo/limite no ambiente. Não abrir defeito de código; recarregar ou rotacionar a massa sintética.
- `DE39 = 91` (Emissor/Switch indisponível - Timeout): Classificação `INSTABILIDADE_AMBIENTE`. Indica latência acima do SLA ou queda do autorizador/HSM. Avaliar protocolo de desfazimento MTI 0400.
- `DE39 = 94` (Transação duplicada): Classificação `BUG_GERADOR_MASSA`. Indica colisão de `DE11_STAN` em execuções paralelas no mesmo terminal `DE41`. Exige revisão do gerador atômico de STAN (SQLite `BEGIN IMMEDIATE` ou Lua script Redis).
- `DE39 = 05` / `14` / `54`: Recusa genérica, cartão inválido (Luhn) ou cartão vencido (`DE14`).
