# Manual de Canais de Pagamento: ATM, POS e PDV (TEF)

## Canal ATM (Terminal de Autoatendimento)
O canal ATM processa saques em espécie, consultas de saldo e transferências com captura obrigatória de chip EMV (DE22 = 051) e PIN criptografado via HSM.
- Código de processamento padrão (DE03): `010000` para saque financeiro.
- Identificação do terminal (DE41): prefixo `ATM` com 8 caracteres (ex.: `ATM00001`).
- Validações obrigatórias de QA: teto de saque por transação, disponibilidade de cédulas simulada, timeout de dispensação e disparo automático de desfazimento MTI 0400 caso a confirmação mecânica falhe.

## Canal POS (Point of Sale / SmartPOS)
O canal POS compreende maquininhas dedicadas e SmartPOS com captura contactless (NFC) ou chip (DE22 = 071), operando em crédito à vista, parcelado ou débito.
- Código de processamento padrão (DE03): `003000` para compra crédito e `203000` para estorno/cancelamento.
- Identificação do terminal (DE41): prefixo `POS` com 8 caracteres (ex.: `POS00001`).
- Validações obrigatórias de QA: fallback de rede 4G/Wi-Fi, rejeição de PAN fora dos BINs de teste homologados (411111, 550000, 601100), teto operacional em centavos (`DE04`) e moeda BRL (`DE49 = 986`).

## Canal PDV (Ponto de Venda / TEF Frente de Caixa)
O canal PDV integra automação comercial ao PinPad via TEF dedicado ou IP, exigindo sincronismo estrito entre comprovante fiscal (NFC-e/SAT) e confirmação financeira.
- Código de processamento padrão (DE03): `000000` para compra/débito TEF e `200000` para desfazimento ou cancelamento.
- Modo de entrada típico (DE22): `052` (chip EMV via PinPad integrado).
- Identificação do terminal (DE41): prefixo `PDV` com 8 caracteres (ex.: `PDV00001`).
- Validações obrigatórias de QA: travamento de múltiplas cobranças simultâneas, unicidade do `DE11_STAN` por terminal em alto volume e confirmação em duas fases (pendência TEF).
