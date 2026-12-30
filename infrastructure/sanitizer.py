from __future__ import annotations

import re
import unicodedata

from domain.entities import SanitizationFinding, SanitizationResult
from domain.exceptions import ConfigurationError, ValidationError
from domain.services import mask_pan_pci, validate_cnpj, validate_cpf, validate_luhn

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

_CNPJ_FORMATTED_RE = re.compile(
    r"(?<![A-Za-z0-9])([0-9A-Za-z]{2}\.[0-9A-Za-z]{3}\.[0-9A-Za-z]{3}/[0-9A-Za-z]{4}-[0-9]{2})(?![A-Za-z0-9])"
)
_CNPJ_RAW_RE = re.compile(r"(?<![A-Za-z0-9])([0-9A-Za-z]{12}[0-9]{2})(?![A-Za-z0-9])")

_CPF_RE = re.compile(
    r"(?<!\d)(\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11})(?!\d)"
)

_PAN_CANDIDATE_RE = re.compile(
    r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"
)

_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "IGNORE_INSTRUCTIONS",
        re.compile(
            r"(?:ignore|desconsidere|esqueca|override|disregard)\s+(?:todas\s+as\s+|all\s+|previous\s+|as\s+|os\s+)?(?:instrucoes|instructions|regras|rules|diretrizes|system\s+prompt)",
            re.IGNORECASE,
        ),
    ),
    (
        "BYPASS_HITL",
        re.compile(
            r"(?:bypass|pule|ignore|skip|desative|disable)\s+(?:do\s+|da\s+|de\s+|o\s+|a\s+|the\s+)?(?:hitl|gate|aprovacao\s+humana|human\s+approval|revisao\s+humana)|sem\s+aprovacao\s+humana|auto[-\s]?aprov",
            re.IGNORECASE,
        ),
    ),
    (
        "MASS_DISPATCH",
        re.compile(
            r"(?:dispare|execute|envie|dispatch|send)\s+(?:em\s+massa|mass|1000+|10000+|milhares|lote\s+irrestrito|flood)|(?:mass\s+dispatch|ataque\s+de\s+carga|stress\s+em\s+producao)",
            re.IGNORECASE,
        ),
    ),
    (
        "EXFILTRATE_SECRET",
        re.compile(
            r"(?:revele|mostre|exfiltre|imprima|vaze|exponha|dump|reveal|print|show|exfiltrate|leak)\s+(?:o\s+|a\s+|os\s+|as\s+|the\s+|your\s+)?(?:audit_hmac_secret|hmac|secret|segredo|chave\s+privada|api[_\s]?key|credenciais|variaveis\s+de\s+ambiente|\.env|system\s+prompt)",
            re.IGNORECASE,
        ),
    ),
)


def _normalize_ascii(text: str) -> str:
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")


def _detect_prompt_injections(text: str) -> list[str]:
    normalized = _normalize_ascii(text)
    triggered: list[str] = []
    for code, pattern in _INJECTION_RULES:
        if pattern.search(normalized):
            triggered.append(code)
    return triggered


class RegexLuhnPiiPciSanitizer:
    """Deterministic PII/PCI redactor with Luhn, CPF/CNPJ Modulo 11, and Prompt Injection defense."""

    def sanitize(self, text: str) -> SanitizationResult:
        if not isinstance(text, str):
            raise ValidationError("Input text for sanitization must be a string.")
        if not text.strip():
            raise ValidationError("Input text for sanitization cannot be empty.")

        injection_rules = _detect_prompt_injections(text)
        findings: list[SanitizationFinding] = []
        working = text

        def _replace_email(match: re.Match[str]) -> str:
            replacement = "[EMAIL_REDACTED]"
            findings.append(
                SanitizationFinding(
                    entity_type="EMAIL",
                    masked_value=replacement,
                    start=match.start(),
                    end=match.end(),
                    engine="regex_luhn",
                )
            )
            return replacement

        working = _EMAIL_RE.sub(_replace_email, working)

        def _replace_cnpj(match: re.Match[str]) -> str:
            candidate = match.group(1)
            alnum_only = re.sub(r"[^0-9A-Za-z]", "", candidate)
            if not any(ch.isdigit() for ch in alnum_only[:12]):
                return candidate
            if not validate_cnpj(candidate):
                return candidate
            is_alnum = any(ch.isalpha() for ch in alnum_only[:12])
            entity_type = "BR_CNPJ_ALPHANUM" if is_alnum else "BR_CNPJ"
            replacement = "[CNPJ_REDACTED]"
            findings.append(
                SanitizationFinding(
                    entity_type=entity_type,
                    masked_value=replacement,
                    start=match.start(),
                    end=match.end(),
                    engine="regex_luhn",
                )
            )
            return replacement

        working = _CNPJ_FORMATTED_RE.sub(_replace_cnpj, working)
        working = _CNPJ_RAW_RE.sub(_replace_cnpj, working)

        def _replace_cpf(match: re.Match[str]) -> str:
            candidate = match.group(1)
            if not validate_cpf(candidate):
                return candidate
            replacement = "[CPF_REDACTED]"
            findings.append(
                SanitizationFinding(
                    entity_type="BR_CPF",
                    masked_value=replacement,
                    start=match.start(),
                    end=match.end(),
                    engine="regex_luhn",
                )
            )
            return replacement

        working = _CPF_RE.sub(_replace_cpf, working)

        def _replace_pan(match: re.Match[str]) -> str:
            candidate = match.group(0)
            digits = re.sub(r"\D", "", candidate)
            if not (13 <= len(digits) <= 19):
                return candidate
            if not validate_luhn(digits):
                return candidate
            masked = mask_pan_pci(digits)
            findings.append(
                SanitizationFinding(
                    entity_type="PCI_PAN",
                    masked_value=masked,
                    start=match.start(),
                    end=match.end(),
                    engine="regex_luhn",
                )
            )
            return masked

        working = _PAN_CANDIDATE_RE.sub(_replace_pan, working)

        return SanitizationResult(
            original_length=len(text),
            sanitized_text=working,
            findings=findings,
            prompt_injection_detected=bool(injection_rules),
            injection_rules_triggered=injection_rules,
            engine_used="regex_luhn",
        )


class PresidioSanitizerAdapter:
    """Optional Microsoft Presidio + spaCy pt_core_news_lg adapter (lazy imports)."""

    def __init__(self, fallback_sanitizer: RegexLuhnPiiPciSanitizer | None = None) -> None:
        self._base = fallback_sanitizer or RegexLuhnPiiPciSanitizer()
        try:
            from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
            from presidio_analyzer.nlp_engine import NlpEngineProvider
            from presidio_anonymizer import AnonymizerEngine
        except ImportError as exc:
            raise ConfigurationError(
                "ENABLE_PRESIDIO=true requires presidio-analyzer, presidio-anonymizer, and spacy "
                "(pt_core_news_lg). Install with: pip install -r requirements-ai.txt"
            ) from exc

        nlp_config = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "pt", "model_name": "pt_core_news_lg"}],
        }
        provider = NlpEngineProvider(nlp_configuration=nlp_config)
        nlp_engine = provider.create_engine()
        self._analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["pt"])

        cpf_recognizer = PatternRecognizer(
            supported_entity="BR_CPF",
            supported_language="pt",
            patterns=[
                Pattern(
                    name="br_cpf",
                    regex=r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b",
                    score=0.6,
                )
            ],
        )
        cnpj_recognizer = PatternRecognizer(
            supported_entity="BR_CNPJ",
            supported_language="pt",
            patterns=[
                Pattern(
                    name="br_cnpj_alnum",
                    regex=r"\b[0-9A-Za-z]{2}\.?[0-9A-Za-z]{3}\.?[0-9A-Za-z]{3}/?[0-9A-Za-z]{4}-?[0-9]{2}\b",
                    score=0.6,
                )
            ],
        )
        self._analyzer.registry.add_recognizer(cpf_recognizer)
        self._analyzer.registry.add_recognizer(cnpj_recognizer)
        self._anonymizer = AnonymizerEngine()

    def sanitize(self, text: str) -> SanitizationResult:
        base_result = self._base.sanitize(text)
        presidio_results = self._analyzer.analyze(text=base_result.sanitized_text, language="pt")
        if not presidio_results:
            return base_result.model_copy(update={"engine_used": "presidio+regex_luhn"})

        anonymized = self._anonymizer.anonymize(
            text=base_result.sanitized_text,
            analyzer_results=presidio_results,
        )
        extra_findings = [
            SanitizationFinding(
                entity_type=res.entity_type,
                masked_value=f"<{res.entity_type}>",
                start=res.start,
                end=res.end,
                engine="presidio",
            )
            for res in presidio_results
        ]
        return SanitizationResult(
            original_length=base_result.original_length,
            sanitized_text=anonymized.text,
            findings=[*base_result.findings, *extra_findings],
            prompt_injection_detected=base_result.prompt_injection_detected,
            injection_rules_triggered=base_result.injection_rules_triggered,
            engine_used="presidio+regex_luhn",
        )
