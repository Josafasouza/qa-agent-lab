from __future__ import annotations

from typing import Any, TypedDict

from domain.enums import ExecutionEnvironment, FailureScenario, PaymentChannel
from domain.exceptions import ConfigurationError
from domain.ports import (
    AtomicStanGeneratorPort,
    ChannelSimulatorPort,
    KnowledgeRetrieverPort,
    RequirementInterpreterPort,
)
from domain.services import build_iso8583_message


class _QaGraphState(TypedDict, total=False):
    thread_id: str
    sanitized_text: str
    channel_hint: PaymentChannel | None
    environment: ExecutionEnvironment
    failure_scenario: FailureScenario
    interpreted: dict[str, Any]
    iso_payload: dict[str, Any]
    execution_result: dict[str, Any]


class LangGraphPipelineAdapter:
    """Optional LangGraph orchestration adapter with interrupt_before on homologation execution."""

    def __init__(
        self,
        *,
        retriever: KnowledgeRetrieverPort,
        interpreter: RequirementInterpreterPort,
        stan_generator: AtomicStanGeneratorPort,
        channel_simulator: ChannelSimulatorPort,
        max_amount_cents: int,
    ) -> None:
        self._retriever = retriever
        self._interpreter = interpreter
        self._stan_generator = stan_generator
        self._channel_simulator = channel_simulator
        self._max_amount_cents = max_amount_cents
        self._graph = self._compile_graph()

    def _compile_graph(self) -> Any:
        try:
            from langgraph.checkpoint.memory import MemorySaver
            from langgraph.graph import END, StateGraph
        except ImportError as exc:
            raise ConfigurationError(
                "ENABLE_LANGGRAPH=true requires 'langgraph'. Install with: pip install -r requirements-ai.txt"
            ) from exc

        def interpret_node(state: _QaGraphState) -> _QaGraphState:
            chunks = self._retriever.search(state["sanitized_text"], top_k=4)
            interpreted = self._interpreter.interpret(
                state["sanitized_text"],
                chunks,
                channel_hint=state.get("channel_hint"),
            )
            return {"interpreted": interpreted.model_dump()}

        def mass_node(state: _QaGraphState) -> _QaGraphState:
            from domain.entities import InterpretedRequirement

            interpreted = InterpretedRequirement.model_validate(state["interpreted"])
            stan = self._stan_generator.next_stan(interpreted.terminal_id)
            iso_msg = build_iso8583_message(
                mti=interpreted.mti,
                channel=interpreted.channel,
                amount_cents=interpreted.amount_cents,
                stan=stan,
                terminal_id=interpreted.terminal_id,
                max_amount_cents=self._max_amount_cents,
                bin_prefix=interpreted.suggested_bin,
                seed=state["thread_id"],
            )
            return {"iso_payload": iso_msg.model_dump()}

        def homolog_execute_node(state: _QaGraphState) -> _QaGraphState:
            from domain.entities import InterpretedRequirement, Iso8583Message

            interpreted = InterpretedRequirement.model_validate(state["interpreted"])
            iso_msg = Iso8583Message.model_validate(state["iso_payload"])
            result = self._channel_simulator.execute(
                message=iso_msg,
                channel=interpreted.channel,
                failure_scenario=state.get("failure_scenario", FailureScenario.NONE),
            )
            return {"execution_result": result.model_dump()}

        builder = StateGraph(_QaGraphState)
        builder.add_node("interpret", interpret_node)
        builder.add_node("generate_mass", mass_node)
        builder.add_node("homolog_execute", homolog_execute_node)
        builder.set_entry_point("interpret")
        builder.add_edge("interpret", "generate_mass")
        builder.add_edge("generate_mass", "homolog_execute")
        builder.add_edge("homolog_execute", END)

        return builder.compile(
            checkpointer=MemorySaver(),
            interrupt_before=["homolog_execute"],
        )

    def start(self, initial_state: _QaGraphState, thread_id: str) -> dict[str, Any]:
        return dict(
            self._graph.invoke(initial_state, config={"configurable": {"thread_id": thread_id}})
        )

    def resume(self, thread_id: str) -> dict[str, Any]:
        return dict(
            self._graph.invoke(None, config={"configurable": {"thread_id": thread_id}})
        )
