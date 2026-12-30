from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone
import hashlib
import re
from typing import Any

from domain.entities import Iso8583Message
from domain.enums import (
    AutonomyLevel,
    ExecutionEnvironment,
    IsoMti,
    PaymentChannel,
    TriageClassification,
    UserRole,
)
from domain.exceptions import (
    LimitExceededError,
    UnauthorizedRoleError,
    ValidationError,
)

ALLOWED_TEST_BINS: tuple[str, ...] = ("411111", "550000", "601100")

_PROCESSING_CODES: dict[tuple[PaymentChannel, IsoMti], str] = {
    (PaymentChannel.ATM, IsoMti.AUTH_REQUEST): "010000",
    (PaymentChannel.ATM, IsoMti.FINANCIAL_REQUEST): "010000",
    (PaymentChannel.ATM, IsoMti.REVERSAL_REQUEST): "200000",
    (PaymentChannel.POS, IsoMti.AUTH_REQUEST): "003000",
    (PaymentChannel.POS, IsoMti.FINANCIAL_REQUEST): "003000",
    (PaymentChannel.POS, IsoMti.REVERSAL_REQUEST): "203000",
    (PaymentChannel.PDV, IsoMti.AUTH_REQUEST): "000000",
    (PaymentChannel.PDV, IsoMti.FINANCIAL_REQUEST): "000000",
    (PaymentChannel.PDV, IsoMti.REVERSAL_REQUEST): "200000",
}

_POS_ENTRY_MODES: dict[PaymentChannel, str] = {
    PaymentChannel.ATM: "051",
    PaymentChannel.POS: "071",
    PaymentChannel.PDV: "052",
}

_DIGITS_ONLY_RE = re.compile(r"\D+")
_ALNUM_ONLY_RE = re.compile(r"[^0-9A-Za-z]+")


def compute_luhn_check_digit(partial_digits: str) -> str:
    if not partial_digits or not partial_digits.isdigit():
        raise ValidationError("Partial PAN payload must contain only numeric digits.")
    if len(partial_digits) < 12 or len(partial_digits) > 18:
        raise ValidationError("Partial PAN length must be between 12 and 18 digits.")

    total = 0
    for idx, ch in enumerate(reversed(partial_digits)):
        digit = int(ch)
        if idx % 2 == 0:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return str((10 - (total % 10)) % 10)


def validate_luhn(card_number: str) -> bool:
    if not isinstance(card_number, str):
        return False
    digits = _DIGITS_ONLY_RE.sub("", card_number)
    if len(digits) < 13 or len(digits) > 19 or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False

    total = 0
    for idx, ch in enumerate(reversed(digits)):
        digit = int(ch)
        if idx % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def mask_pan_pci(pan: str) -> str:
    if not isinstance(pan, str) or not pan.strip():
        raise ValidationError("PAN cannot be empty.")
    digits = _DIGITS_ONLY_RE.sub("", pan)
    if len(digits) < 13 or len(digits) > 19:
        raise ValidationError("PAN must contain between 13 and 19 digits for PCI masking.")
    middle_len = len(digits) - 10
    return f"{digits[:6]}{'*' * middle_len}{digits[-4:]}"


def generate_deterministic_pan(
    bin_prefix: str = "411111",
    seed: str | int = "default",
    length: int = 16,
) -> tuple[str, str]:
    if bin_prefix not in ALLOWED_TEST_BINS:
        raise ValidationError(
            f"BIN '{bin_prefix}' is not in allowed synthetic test BINs: {ALLOWED_TEST_BINS}."
        )
    if length not in (16, 19):
        raise ValidationError("Synthetic PAN length must be 16 or 19 digits.")
    seed_str = str(seed).strip()
    if not seed_str:
        raise ValidationError("Seed cannot be empty for deterministic PAN generation.")

    digest = hashlib.sha256(f"{bin_prefix}:{seed_str}:{length}".encode("utf-8")).hexdigest()
    account_len = length - len(bin_prefix) - 1
    body_digits = "".join(str(int(digest[i : i + 2], 16) % 10) for i in range(0, account_len * 2, 2))
    partial = f"{bin_prefix}{body_digits}"
    full_pan = f"{partial}{compute_luhn_check_digit(partial)}"
    return full_pan, mask_pan_pci(full_pan)


def validate_cpf(cpf: str) -> bool:
    if not isinstance(cpf, str):
        return False
    digits = _DIGITS_ONLY_RE.sub("", cpf)
    if len(digits) != 11 or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False

    first_sum = sum(int(digits[i]) * (10 - i) for i in range(9))
    first_rem = (first_sum * 10) % 11
    first_digit = 0 if first_rem == 10 else first_rem
    if first_digit != int(digits[9]):
        return False

    second_sum = sum(int(digits[i]) * (11 - i) for i in range(10))
    second_rem = (second_sum * 10) % 11
    second_digit = 0 if second_rem == 10 else second_rem
    return second_digit == int(digits[10])


def generate_synthetic_cpf(seed: str | int = "default") -> str:
    seed_str = str(seed).strip()
    if not seed_str:
        raise ValidationError("Seed cannot be empty for synthetic CPF generation.")

    digest = hashlib.sha256(f"cpf:{seed_str}".encode("utf-8")).hexdigest()
    base = [int(digest[i : i + 2], 16) % 10 for i in range(0, 18, 2)]
    if len(set(base)) == 1:
        base[-1] = (base[-1] + 1) % 10

    first_sum = sum(base[i] * (10 - i) for i in range(9))
    first_rem = (first_sum * 10) % 11
    d1 = 0 if first_rem == 10 else first_rem
    base.append(d1)

    second_sum = sum(base[i] * (11 - i) for i in range(10))
    second_rem = (second_sum * 10) % 11
    d2 = 0 if second_rem == 10 else second_rem
    base.append(d2)

    raw = "".join(str(d) for d in base)
    return f"{raw[:3]}.{raw[3:6]}.{raw[6:9]}-{raw[9:]}"


def validate_cnpj(cnpj: str) -> bool:
    """Validate classic numeric and Receita Federal alphanumeric CNPJ (Modulo 11)."""
    if not isinstance(cnpj, str):
        return False
    cleaned = _ALNUM_ONLY_RE.sub("", cnpj).upper()
    if len(cleaned) != 14:
        return False
    if not cleaned[12:].isdigit():
        return False
    if not all(("0" <= ch <= "9") or ("A" <= ch <= "Z") for ch in cleaned[:12]):
        return False
    if len(set(cleaned)) == 1:
        return False

    values = [ord(ch) - 48 for ch in cleaned]
    weights_1 = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
    rem_1 = sum(values[i] * weights_1[i] for i in range(12)) % 11
    d1 = 0 if rem_1 < 2 else 11 - rem_1
    if d1 != values[12]:
        return False

    weights_2 = (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
    rem_2 = sum(values[i] * weights_2[i] for i in range(13)) % 11
    d2 = 0 if rem_2 < 2 else 11 - rem_2
    return d2 == values[13]


def compute_primary_bitmap_hex(data_elements: Iterable[int]) -> str:
    elements = sorted(set(data_elements))
    if not elements:
        raise ValidationError("At least one ISO 8583 data element is required for bitmap calculation.")
    bitmap_int = 0
    for de in elements:
        if not isinstance(de, int) or de < 1 or de > 64:
            raise ValidationError(f"Primary bitmap only supports data elements 1..64; received {de}.")
        bitmap_int |= 1 << (64 - de)
    return f"{bitmap_int:016X}"


def build_iso8583_message(
    *,
    mti: IsoMti,
    channel: PaymentChannel,
    amount_cents: int,
    stan: str,
    terminal_id: str,
    max_amount_cents: int,
    bin_prefix: str = "411111",
    seed: str = "default",
    transmission_dt: str | None = None,
) -> Iso8583Message:
    if amount_cents <= 0:
        raise ValidationError("Transaction amount must be strictly positive.")
    if max_amount_cents <= 0:
        raise ValidationError("MAX_TRANSACTION_AMOUNT_CENTS must be strictly positive.")
    if amount_cents > max_amount_cents:
        raise LimitExceededError(
            f"Transaction amount ({amount_cents} cents) exceeds operational ceiling "
            f"({max_amount_cents} cents)."
        )
    if not stan.isdigit() or len(stan) != 6:
        raise ValidationError("DE11_STAN must be a 6-digit numeric string.")
    normalized_terminal = terminal_id.strip().upper()
    if not normalized_terminal or len(normalized_terminal) > 8:
        raise ValidationError("DE41 terminal_id must be 1 to 8 characters.")
    de41 = normalized_terminal.ljust(8, "0")[:8]

    _, masked_pan = generate_deterministic_pan(bin_prefix=bin_prefix, seed=f"{seed}:{stan}")
    synthetic_cpf = generate_synthetic_cpf(seed=f"{seed}:{stan}")
    de03 = _PROCESSING_CODES[(channel, mti)]
    de04 = f"{amount_cents:012d}"
    de07 = transmission_dt or datetime.now(timezone.utc).strftime("%m%d%H%M%S")
    if not de07.isdigit() or len(de07) != 10:
        raise ValidationError("DE07 transmission datetime must be 10 digits (MMDDhhmmss).")
    de14 = "2912"
    de22 = _POS_ENTRY_MODES[channel]
    de49 = "986"

    active_des = [2, 3, 4, 7, 11, 14, 22, 41, 49]
    bitmap_hex = compute_primary_bitmap_hex(active_des)
    raw_preview = (
        f"{mti.value}|{bitmap_hex}|DE02={masked_pan}|DE03={de03}|DE04={de04}|"
        f"DE07={de07}|DE11={stan}|DE14={de14}|DE22={de22}|DE41={de41}|DE49={de49}"
    )
    return Iso8583Message(
        mti=mti,
        primary_bitmap_hex=bitmap_hex,
        active_data_elements=active_des,
        de02_pan_masked=masked_pan,
        de03_processing_code=de03,
        de04_amount_cents=de04,
        de07_transmission_datetime=de07,
        de11_stan=stan,
        de14_expiration_date=de14,
        de22_pos_entry_mode=de22,
        de41_terminal_id=de41,
        de49_currency_code=de49,
        amount_cents_int=amount_cents,
        synthetic_cpf=synthetic_cpf,
        raw_preview=raw_preview,
    )


def requires_hitl_gate(
    autonomy_level: AutonomyLevel,
    environment: ExecutionEnvironment,
) -> tuple[bool, str]:
    if autonomy_level == AutonomyLevel.L1_ASSISTED:
        return True, "Autonomia L1 (Assistido) exige aprovação humana antes de qualquer disparo."
    if autonomy_level == AutonomyLevel.L2_GUARDRAILED:
        return True, "Autonomia L2 (Guardrailed) pausa no Gate HITL para revisão de massa e ISO 8583."
    if autonomy_level == AutonomyLevel.L3_AUTONOMOUS_SANDBOX:
        if environment == ExecutionEnvironment.SANDBOX:
            return False, "Autonomia L3 autorizada para execução direta em ambiente SANDBOX."
        return (
            True,
            "Política HITL obrigatória: L3 nunca auto-executa em HOMOLOG_SHARED.",
        )
    raise ValidationError(f"Unsupported autonomy level: {autonomy_level}")


def assert_role_can_decide_hitl(role: UserRole) -> None:
    if role not in (UserRole.QA_LEAD, UserRole.QA_ANALYST):
        raise UnauthorizedRoleError(
            f"Perfil '{role.value}' não possui permissão RBAC para aprovar ou rejeitar o Gate HITL."
        )


def classify_channel_triage(de39: str) -> tuple[TriageClassification, str, str, str]:
    mapping: dict[str, tuple[TriageClassification, str, str, str]] = {
        "00": (
            TriageClassification.SUCESSO,
            "Transação aprovada pelo autorizador",
            "Código DE39=00 confirma autorização dentro do SLA esperado.",
            "Registrar evidência na suíte de regressão e encerrar execução.",
        ),
        "51": (
            TriageClassification.MASSA_SEM_SALDO,
            "Saldo ou limite insuficiente",
            "DE39=51 indica que a conta/cartão sintético da massa não possui saldo disponível.",
            "Recarregar saldo sintético ou rotacionar cartão de teste no provisionador de massa.",
        ),
        "91": (
            TriageClassification.INSTABILIDADE_AMBIENTE,
            "Emissor ou switch indisponível (Timeout)",
            "DE39=91 aponta indisponibilidade/timeout no autorizador; avaliar desfazimento MTI 0400.",
            "Verificar saúde do simulador/HSM e disparar rotina de desfazimento MTI 0400 se aplicável.",
        ),
        "94": (
            TriageClassification.BUG_GERADOR_MASSA,
            "Transação duplicada (STAN colidido)",
            "DE39=94 evidencia reutilização indevida de DE11_STAN no mesmo terminal/janela.",
            "Auditar gerador atômico de STAN (SQLite/Redis) e investigar concorrência em DE41.",
        ),
    }
    if de39 in mapping:
        return mapping[de39]
    return (
        TriageClassification.INSTABILIDADE_AMBIENTE,
        f"Código DE39={de39} não mapeado",
        "Resposta inesperada do autorizador para o cenário configurado.",
        "Inspecionar logs do switch ISO 8583 e consultar manual de códigos DE39.",
    )


def sanitize_dict_for_audit(data: Any) -> Any:
    """Recursively enforce PCI PAN masking before persisting audit payloads."""
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for key, value in data.items():
            key_lower = str(key).lower()
            if isinstance(value, str) and any(token in key_lower for token in ("pan", "de02", "card")):
                if "*" not in value and validate_luhn(value):
                    sanitized[key] = mask_pan_pci(value)
                else:
                    sanitized[key] = value
            else:
                sanitized[key] = sanitize_dict_for_audit(value)
        return sanitized
    if isinstance(data, list):
        return [sanitize_dict_for_audit(item) for item in data]
    if isinstance(data, str) and "*" not in data:
        digits = _DIGITS_ONLY_RE.sub("", data)
        if 13 <= len(digits) <= 19 and len(digits) == len(data.replace(" ", "").replace("-", "")):
            if validate_luhn(digits):
                return mask_pan_pci(digits)
    return data
