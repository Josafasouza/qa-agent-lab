from __future__ import annotations

from typing import Any

from domain.enums import IsoMti, PaymentChannel
from domain.exceptions import ConfigurationError, ValidationError
from domain.ports import AtomicStanGeneratorPort
from domain.services import (
    ALLOWED_TEST_BINS,
    build_iso8583_message,
    mask_pan_pci,
    validate_cnpj,
    validate_cpf,
    validate_luhn,
)


def generate_iso8583_test_payload(
    *,
    channel: str,
    mti: str,
    amount_cents: int,
    terminal_id: str,
    bin_prefix: str = "411111",
    seed: str = "mcp-lab",
    stan_generator: AtomicStanGeneratorPort | None = None,
    max_amount_cents: int = 500_000,
) -> dict[str, Any]:
    """Deterministic MCP tool: builds an ISO 8583 test message with PCI-masked DE02."""
    try:
        parsed_channel = PaymentChannel(channel.strip().upper())
    except ValueError as exc:
        raise ValidationError(f"Unsupported payment channel: {channel}") from exc

    try:
        parsed_mti = IsoMti(mti.strip())
    except ValueError as exc:
        raise ValidationError(f"Unsupported ISO 8583 MTI: {mti}") from exc

    stan = stan_generator.next_stan(terminal_id) if stan_generator is not None else "000001"
    message = build_iso8583_message(
        mti=parsed_mti,
        channel=parsed_channel,
        amount_cents=amount_cents,
        stan=stan,
        terminal_id=terminal_id,
        max_amount_cents=max_amount_cents,
        bin_prefix=bin_prefix,
        seed=seed,
    )
    return message.model_dump()


def validate_luhn_and_cpf(
    *,
    card_number: str | None = None,
    cpf: str | None = None,
    cnpj: str | None = None,
) -> dict[str, Any]:
    """Deterministic MCP tool: validates PAN (Luhn), CPF (Modulo 11), and CNPJ (numeric/alnum)."""
    if not any([card_number, cpf, cnpj]):
        raise ValidationError("Provide at least one value among card_number, cpf, or cnpj.")

    result: dict[str, Any] = {}
    if card_number is not None:
        is_valid_luhn = validate_luhn(card_number)
        digits = "".join(ch for ch in card_number if ch.isdigit())
        result["card"] = {
            "luhn_valid": is_valid_luhn,
            "masked_pan": mask_pan_pci(digits) if 13 <= len(digits) <= 19 else "[INVALID_LENGTH]",
            "allowed_test_bin": digits[:6] in ALLOWED_TEST_BINS if len(digits) >= 6 else False,
        }
    if cpf is not None:
        result["cpf"] = {"valid_mod11": validate_cpf(cpf)}
    if cnpj is not None:
        result["cnpj"] = {"valid_mod11": validate_cnpj(cnpj)}
    return result


def list_mcp_tool_specs() -> list[dict[str, Any]]:
    return [
        {
            "name": "generate_iso8583_test_payload",
            "description": (
                "Gera payload ISO 8583 determinístico (MTI 0100/0200/0400, bitmap primário hex, "
                "DE02 mascarado PCI 6+4, DE11 STAN atômico, DE49=986 BRL) respeitando teto operacional."
            ),
            "parameters": {
                "channel": {"type": "string", "enum": ["ATM", "POS", "PDV"]},
                "mti": {"type": "string", "enum": ["0100", "0200", "0400"]},
                "amount_cents": {"type": "integer", "minimum": 1},
                "terminal_id": {"type": "string", "minLength": 1, "maxLength": 8},
                "bin_prefix": {"type": "string", "enum": list(ALLOWED_TEST_BINS), "default": "411111"},
                "seed": {"type": "string", "default": "mcp-lab"},
            },
        },
        {
            "name": "validate_luhn_and_cpf",
            "description": (
                "Valida PAN por algoritmo de Luhn (devolvendo sempre versão mascarada 6+4), "
                "CPF por Módulo 11 e CNPJ numérico ou alfanumérico por Módulo 11."
            ),
            "parameters": {
                "card_number": {"type": "string", "nullable": True},
                "cpf": {"type": "string", "nullable": True},
                "cnpj": {"type": "string", "nullable": True},
            },
        },
    ]


def build_fastmcp_server(
    *,
    stan_generator: AtomicStanGeneratorPort | None = None,
    max_amount_cents: int = 500_000,
) -> Any:
    """Create a FastMCP server exposing typed deterministic QA payment tools (lazy SDK import)."""
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise ConfigurationError(
            "FastMCP server requires optional dependency 'mcp'. Install with: pip install -r requirements-ai.txt"
        ) from exc

    mcp = FastMCP("qa-agent-lab-payments")

    @mcp.tool()
    def mcp_generate_iso8583_test_payload(
        channel: str,
        mti: str = "0200",
        amount_cents: int = 15000,
        terminal_id: str = "POS00001",
        bin_prefix: str = "411111",
        seed: str = "mcp-lab",
    ) -> dict[str, Any]:
        return generate_iso8583_test_payload(
            channel=channel,
            mti=mti,
            amount_cents=amount_cents,
            terminal_id=terminal_id,
            bin_prefix=bin_prefix,
            seed=seed,
            stan_generator=stan_generator,
            max_amount_cents=max_amount_cents,
        )

    @mcp.tool()
    def mcp_validate_luhn_and_cpf(
        card_number: str | None = None,
        cpf: str | None = None,
        cnpj: str | None = None,
    ) -> dict[str, Any]:
        return validate_luhn_and_cpf(card_number=card_number, cpf=cpf, cnpj=cnpj)

    return mcp


if __name__ == "__main__":
    from infrastructure.config import AppSettings
    from infrastructure.sqlite_store import SqliteAtomicStanGenerator

    cfg = AppSettings.from_env()
    server = build_fastmcp_server(
        stan_generator=SqliteAtomicStanGenerator(cfg.sqlite_db_path),
        max_amount_cents=cfg.max_transaction_amount_cents,
    )
    server.run()
