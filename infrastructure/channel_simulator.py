from __future__ import annotations

from datetime import datetime, timezone

from domain.entities import ChannelExecutionResult, Iso8583Message
from domain.enums import FailureScenario, PaymentChannel
from domain.services import classify_channel_triage

_SCENARIO_TO_DE39: dict[FailureScenario, str] = {
    FailureScenario.NONE: "00",
    FailureScenario.INSUFFICIENT_FUNDS: "51",
    FailureScenario.TIMEOUT: "91",
    FailureScenario.DUPLICATE_STAN: "94",
}

_BASE_LATENCY_MS: dict[PaymentChannel, int] = {
    PaymentChannel.ATM: 210,
    PaymentChannel.POS: 145,
    PaymentChannel.PDV: 115,
}


class DeterministicChannelSimulator:
    """Deterministic ATM/POS/PDV channel simulator with selectable DE39 failure scenarios."""

    def execute(
        self,
        *,
        message: Iso8583Message,
        channel: PaymentChannel,
        failure_scenario: FailureScenario,
    ) -> ChannelExecutionResult:
        de39 = _SCENARIO_TO_DE39[failure_scenario]
        triage, de39_desc, rationale, action = classify_channel_triage(de39)

        latency_ms = _BASE_LATENCY_MS[channel]
        if failure_scenario == FailureScenario.TIMEOUT:
            latency_ms = 5_020
        elif failure_scenario == FailureScenario.DUPLICATE_STAN:
            latency_ms += 45

        return ChannelExecutionResult(
            channel=channel,
            terminal_id=message.de41_terminal_id,
            mti=message.mti,
            de11_stan=message.de11_stan,
            de39_response_code=de39,
            de39_description=de39_desc,
            latency_ms=latency_ms,
            failure_scenario=failure_scenario,
            approved=de39 == "00",
            triage=triage,
            triage_rationale=rationale,
            recommended_action=action,
            executed_at=datetime.now(timezone.utc).isoformat(),
        )
