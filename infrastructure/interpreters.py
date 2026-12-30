from __future__ import annotations

import json
import re
import unicodedata

from domain.entities import BddScenario, InterpretedRequirement, KnowledgeChunk
from domain.enums import IsoMti, PaymentChannel
from domain.exceptions import ConfigurationError, ValidationError

_BRL_PATTERN = re.compile(
    r"(?:r\$\s*)(\d{1,3}(?:\.\d{3})*(?:,\d{1,2})?|\d+(?:[.,]\d{1,2})?)",
    re.IGNORECASE,
)
_REAIS_PATTERN = re.compile(
    r"\b(\d{1,3}(?:\.\d{3})*(?:,\d{1,2})?|\d+(?:[.,]\d{1,2})?)\s*(?:reais|brl)\b",
    re.IGNORECASE,
)
_VALOR_PATTERN = re.compile(
    r"(?:valor(?:\s+de)?|amount(?:\s+of)?|compra(?:\s+de)?|saque(?:\s+de)?|estorno(?:\s+de)?)\s*(?:r\$\s*)?(\d{1,3}(?:\.\d{3})*(?:,\d{1,2})?|\d+(?:[.,]\d{1,2})?)",
    re.IGNORECASE,
)


def _normalize(text: str) -> str:
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii").lower()


def _parse_amount_to_cents(raw_number: str) -> int:
    token = raw_number.strip()
    if "," in token and "." in token:
        token = token.replace(".", "").replace(",", ".")
    elif "," in token:
        token = token.replace(",", ".")
    elif "." in token:
        parts = token.split(".")
        if len(parts[-1]) == 3 and len(parts) >= 2:
            token = "".join(parts)
    value = float(token)
    cents = int(round(value * 100))
    return cents if cents > 0 else 10_000


def _extract_amount_cents(text: str) -> int:
    for pattern in (_BRL_PATTERN, _REAIS_PATTERN, _VALOR_PATTERN):
        match = pattern.search(text)
        if match:
            return _parse_amount_to_cents(match.group(1))
    return 15_000


def _detect_channel(normalized_text: str, channel_hint: PaymentChannel | None) -> PaymentChannel:
    if channel_hint is not None:
        return channel_hint
    if any(kw in normalized_text for kw in ("atm", "saque", "autoatendimento", "cedulas")):
        return PaymentChannel.ATM
    if any(kw in normalized_text for kw in ("pdv", "tef", "pinpad", "frente de caixa", "nfc-e")):
        return PaymentChannel.PDV
    return PaymentChannel.POS


def _detect_mti(normalized_text: str) -> IsoMti:
    if any(kw in normalized_text for kw in ("0400", "estorno", "desfazimento", "cancelamento", "reversal")):
        return IsoMti.REVERSAL_REQUEST
    if any(kw in normalized_text for kw in ("0100", "pre-autorizacao", "pre autorizacao", "consulta de saldo")):
        return IsoMti.AUTH_REQUEST
    return IsoMti.FINANCIAL_REQUEST


def _detect_bin(normalized_text: str) -> str:
    if "550000" in normalized_text or "master" in normalized_text:
        return "550000"
    if "601100" in normalized_text or "discover" in normalized_text or "elo" in normalized_text:
        return "601100"
    return "411111"


class RuleBasedRequirementInterpreter:
    """Offline zero-cost deterministic requirement interpreter producing Pydantic BDD schemas."""

    def interpret(
        self,
        sanitized_text: str,
        retrieved_chunks: list[KnowledgeChunk],
        channel_hint: PaymentChannel | None = None,
    ) -> InterpretedRequirement:
        if not isinstance(sanitized_text, str) or not sanitized_text.strip():
            raise ValidationError("sanitized_text cannot be empty.")

        norm = _normalize(sanitized_text)
        channel = _detect_channel(norm, channel_hint)
        mti = _detect_mti(norm)
        amount_cents = _extract_amount_cents(sanitized_text)
        suggested_bin = _detect_bin(norm)
        terminal_id = f"{channel.value}00001"

        risk_level: str = "LOW"
        if mti == IsoMti.REVERSAL_REQUEST or amount_cents >= 100_000:
            risk_level = "HIGH"
        elif channel == PaymentChannel.ATM or amount_cents >= 30_000:
            risk_level = "MEDIUM"

        amount_brl = f"R$ {amount_cents / 100:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")
        rag_ref = retrieved_chunks[0].section if retrieved_chunks else "Manual Base ISO 8583"

        scenarios = [
            BddScenario(
                id="BDD-01",
                category="HAPPY_PATH",
                title=f"Autorização {channel.value} MTI {mti.value} no valor de {amount_brl}",
                given=f"Um terminal {terminal_id} ({channel.value}) ativo com cartão sintético BIN {suggested_bin} e STAN atômico",
                when=f"O cliente submete a transação ISO 8583 MTI {mti.value} no valor de {amount_brl} (DE49=986)",
                then="O autorizador responde DE39=00 e o triador classifica como SUCESSO",
                expected_de39="00",
                tags=[channel.value.lower(), f"mti_{mti.value}", "happy_path"],
            ),
            BddScenario(
                id="BDD-02",
                category="EDGE_CASE",
                title=f"Saldo insuficiente ou teto operacional no canal {channel.value}",
                given=f"Massa sintética sem saldo disponível conforme diretriz '{rag_ref}'",
                when=f"O terminal {terminal_id} envia transação de {amount_brl} com DE04 validado contra o teto",
                then="O autorizador retorna DE39=51 e o triador classifica como MASSA_SEM_SALDO",
                expected_de39="51",
                tags=[channel.value.lower(), "edge_case", "de39_51"],
            ),
            BddScenario(
                id="BDD-03",
                category="RESILIENCE",
                title=f"Timeout no emissor (DE39=91) e protocolo de desfazimento MTI 0400 ({channel.value})",
                given=f"Latência simulada acima do SLA no autorizador para o terminal {terminal_id}",
                when="A requisição financeira expira antes da confirmação online",
                then="A resposta DE39=91 é classificada como INSTABILIDADE_AMBIENTE recomendando MTI 0400",
                expected_de39="91",
                tags=[channel.value.lower(), "resilience", "mti_0400"],
            ),
            BddScenario(
                id="BDD-04",
                category="SECURITY",
                title="Conformidade PCI-DSS/LGPD e proteção contra colisão DE11_STAN",
                given="Entrada sanitizada sem PAN em claro, CPF ou CNPJ expostos e trilha HMAC ativa",
                when="A mensagem ISO 8583 é auditada com DE02 mascarado (6+4) e STAN único",
                then="Nenhum dado sensível vaza em logs e colisão DE39=94 é sinalizada como BUG_GERADOR_MASSA",
                expected_de39="94",
                tags=[channel.value.lower(), "security", "pci_lgpd"],
            ),
        ]

        summary = (
            f"Cenário {channel.value} | MTI {mti.value} | Valor {amount_brl} | "
            f"BIN sintético {suggested_bin} | Referência RAG: {rag_ref}"
        )

        return InterpretedRequirement(
            summary=summary,
            channel=channel,
            mti=mti,
            amount_cents=amount_cents,
            currency_code="986",
            suggested_bin=suggested_bin,
            terminal_id=terminal_id,
            risk_level=risk_level,  # type: ignore[arg-type]
            needs_hitl_recommendation=risk_level in ("MEDIUM", "HIGH"),
            bdd_scenarios=scenarios,
            retrieved_chunks=retrieved_chunks,
            interpreter_mode="local_rule_based",
            estimated_tokens=max(120, len(sanitized_text.split()) * 4 + len(retrieved_chunks) * 90),
        )


class OpenAiCompatibleInterpreter:
    """Decoupled LLM interpreter for OpenAI, Azure OpenAI, LiteLLM, or Ollama (lazy httpx import)."""

    def __init__(
        self,
        *,
        mode: str,
        base_url: str,
        api_key: str,
        model: str,
        timeout_seconds: int = 30,
    ) -> None:
        if mode not in ("openai", "azure", "litellm", "ollama"):
            raise ConfigurationError(f"Unsupported OpenAiCompatibleInterpreter mode: {mode}")
        if not base_url or not base_url.strip():
            raise ConfigurationError("LLM_BASE_URL cannot be empty for external LLM mode.")
        if mode in ("openai", "azure") and not api_key.strip():
            raise ConfigurationError(f"LLM_API_KEY is required when LLM_MODE={mode}.")
        self._mode = mode
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._model = model
        self._timeout = timeout_seconds

    def interpret(
        self,
        sanitized_text: str,
        retrieved_chunks: list[KnowledgeChunk],
        channel_hint: PaymentChannel | None = None,
    ) -> InterpretedRequirement:
        if not sanitized_text.strip():
            raise ValidationError("sanitized_text cannot be empty.")
        try:
            import httpx
        except ImportError as exc:
            raise ConfigurationError(
                "External LLM mode requires 'httpx'. Install with: pip install -r requirements-ai.txt"
            ) from exc

        context_block = "\n\n".join(
            f"[{chunk.source_path} :: {chunk.section}]\n{chunk.content}"
            for chunk in retrieved_chunks
        )
        system_prompt = (
            "You are a payment QA architect for ATM, POS, and PDV channels. "
            "Return ONLY valid JSON matching InterpretedRequirement fields: "
            "summary, channel (ATM|POS|PDV), mti (0100|0200|0400), amount_cents (int>0), "
            "currency_code ('986'), suggested_bin ('411111'|'550000'|'601100'), terminal_id (8 chars), "
            "risk_level (LOW|MEDIUM|HIGH), needs_hitl_recommendation (bool), "
            "bdd_scenarios (list of {id, category, title, given, when, then, expected_de39, tags})."
        )
        user_prompt = (
            f"Channel hint: {channel_hint.value if channel_hint else 'AUTO'}\n"
            f"RAG Context:\n{context_block}\n\n"
            f"Sanitized Requirement:\n{sanitized_text}"
        )

        headers = {"Content-Type": "application/json"}
        if self._api_key:
            if self._mode == "azure":
                headers["api-key"] = self._api_key
            else:
                headers["Authorization"] = f"Bearer {self._api_key}"

        payload = {
            "model": self._model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

        with httpx.Client(timeout=self._timeout) as client:
            response = client.post(f"{self._base_url}/chat/completions", headers=headers, json=payload)
            response.raise_for_status()
            body = response.json()

        content = body["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        usage_tokens = int(body.get("usage", {}).get("total_tokens", 0))
        parsed["retrieved_chunks"] = [c.model_dump() for c in retrieved_chunks]
        parsed["interpreter_mode"] = f"{self._mode}:{self._model}"
        parsed["estimated_tokens"] = usage_tokens
        return InterpretedRequirement.model_validate(parsed)
