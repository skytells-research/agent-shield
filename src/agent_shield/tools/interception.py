"""Secure tool invocation pipeline.

Every protected tool call must pass through this pipeline before execution:

    Agent Intent -> Identity -> Authorization -> Validation -> Risk -> Policy
    -> Execution -> Evidence

The pipeline never trusts tool names, descriptions, or arguments supplied by
the agent at face value, and it fails closed: any failure in an earlier
stage prevents execution and is still recorded as a :class:`SecurityEvent`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from agent_shield.core.decision import Decision
from agent_shield.core.events import SecurityEvent
from agent_shield.core.identity import AgentIdentity
from agent_shield.policy.engine import PolicyEngine


@dataclass(frozen=True)
class ToolRequest:
    """A single agent-initiated request to invoke a tool.

    Attributes:
        tool_name: Name of the tool being requested (never trusted blindly).
        arguments: Arguments the agent wants to pass to the tool.
        identity: The requesting agent's identity.
        resource: Optional logical resource identifier for policy matching
            (e.g. ``"email.send"``); defaults to ``tool_name`` if unset.
        destination: Optional destination the tool call targets (e.g. a domain).
        data_classification: Optional classification of data involved in the call.
    """

    tool_name: str
    arguments: dict[str, Any]
    identity: AgentIdentity
    resource: str | None = None
    destination: str | None = None
    data_classification: str | None = None

    def __post_init__(self) -> None:
        if not self.tool_name.strip():
            raise ValueError("ToolRequest.tool_name must be non-empty")
        if not isinstance(self.arguments, dict):
            raise ValueError("ToolRequest.arguments must be a dict")

    @property
    def resolved_resource(self) -> str:
        return self.resource if self.resource is not None else self.tool_name


@dataclass(frozen=True)
class RiskAssessment:
    """A preliminary, explicit, configurable risk assessment for a tool request.

    This is intentionally simple for Milestone 1. The full risk engine will
    replace/extend this with a documented, testable scoring model.
    """

    score: float
    factors: tuple[str, ...] = ()


def default_risk_assessor(request: ToolRequest) -> RiskAssessment:
    """A minimal, explicit risk heuristic used until the full risk engine lands.

    This is intentionally simple for Milestone 1. A documented, testable,
    configurable scoring model will replace/extend this in a later milestone.
    """
    score = 0.0
    factors: list[str] = []

    from agent_shield.core.identity import TrustLevel

    if request.identity.trust_level in (TrustLevel.UNTRUSTED, TrustLevel.LOW):
        score += 30
        factors.append("low_trust_identity")

    if request.data_classification in {"credential", "secret", "private_key", "sensitive"}:
        score += 40
        factors.append("sensitive_data")

    if request.destination is not None:
        score += 15
        factors.append("external_destination")

    return RiskAssessment(score=min(score, 100.0), factors=tuple(factors))


Validator = Callable[[ToolRequest], None]
Executor = Callable[[ToolRequest], Any]
RiskAssessor = Callable[[ToolRequest], RiskAssessment]


@dataclass(frozen=True)
class ToolExecutionResult:
    """The outcome of running a request through the pipeline."""

    decision: Decision
    event: SecurityEvent
    result: Any | None = None
    error: str | None = None

    @property
    def executed(self) -> bool:
        return self.error is None and self.decision in (Decision.ALLOW, Decision.AUDIT)


class ToolExecutionPipeline:
    """Enforces identity, authorization, validation, risk, and policy before execution."""

    def __init__(
        self,
        policy_engine: PolicyEngine,
        *,
        capability_prefix: str | None = "tool:",
        validators: list[Validator] | None = None,
        risk_assessor: RiskAssessor = default_risk_assessor,
    ) -> None:
        self._policy_engine = policy_engine
        self._capability_prefix = capability_prefix
        self._validators = list(validators) if validators else []
        self._risk_assessor = risk_assessor

    def execute(self, request: ToolRequest, executor: Executor) -> ToolExecutionResult:
        """Run ``request`` through the full security pipeline.

        ``executor`` is only invoked when the final decision is ``allow`` or
        ``audit``. On any earlier failure the pipeline returns a ``deny``
        result and still produces a :class:`SecurityEvent` for evidence.
        """
        identity = request.identity
        base_kwargs: dict[str, Any] = dict(
            agent_id=identity.agent_id,
            execution_id=identity.execution_id,
            tenant_id=identity.tenant_id,
            tool=request.tool_name,
        )

        # 1. Identity: fail closed on expired/invalid identity.
        if identity.is_expired():
            event = SecurityEvent(
                event_type="tool.request",
                decision=Decision.DENY,
                reason="identity expired",
                **base_kwargs,
            )
            return ToolExecutionResult(
                decision=Decision.DENY, event=event, error="identity expired"
            )

        # 2. Authorization: explicit capability grant required, never assumed.
        if self._capability_prefix is not None:
            required_capability = f"{self._capability_prefix}{request.tool_name}"
            if not identity.has_capability(required_capability):
                event = SecurityEvent(
                    event_type="tool.request",
                    decision=Decision.DENY,
                    reason=f"missing capability '{required_capability}'",
                    metadata={"arguments": request.arguments},
                    **base_kwargs,
                )
                return ToolExecutionResult(
                    decision=Decision.DENY,
                    event=event,
                    error=f"missing capability '{required_capability}'",
                )

        # 3. Validation: reject malformed/unsafe requests before any risk/policy work.
        for validator in self._validators:
            try:
                validator(request)
            except Exception as exc:  # noqa: BLE001 - any validator failure denies the request
                event = SecurityEvent(
                    event_type="tool.request",
                    decision=Decision.DENY,
                    reason=f"validation failed: {exc}",
                    metadata={"arguments": request.arguments},
                    **base_kwargs,
                )
                return ToolExecutionResult(decision=Decision.DENY, event=event, error=str(exc))

        # 4. Risk evaluation.
        risk = self._risk_assessor(request)

        # 5. Policy decision — independent of any model reasoning.
        context: dict[str, Any] = {
            "resource": request.resolved_resource,
            "tool": request.tool_name,
            "data_classification": request.data_classification,
            "destination": request.destination,
            "trust_level": identity.trust_level.value,
            "tenant_id": identity.tenant_id,
            "risk_score": risk.score,
            **request.arguments,
        }
        decision_result = self._policy_engine.evaluate(context)

        event = SecurityEvent(
            event_type="tool.request",
            decision=decision_result.decision,
            policy=decision_result.policy_name,
            risk_score=risk.score,
            data_classification=request.data_classification,
            reason=decision_result.reason,
            metadata={
                "arguments": request.arguments,
                "risk_factors": list(risk.factors),
                "destination": request.destination,
            },
            **base_kwargs,
        )

        # 6. Execution: only allow/audit decisions ever reach the executor.
        if decision_result.decision not in (Decision.ALLOW, Decision.AUDIT):
            return ToolExecutionResult(decision=decision_result.decision, event=event)

        try:
            result = executor(request)
        except Exception as exc:  # noqa: BLE001 - executor failures are recorded, not swallowed silently
            failed_event = SecurityEvent(
                event_type="tool.execution_error",
                decision=decision_result.decision,
                policy=decision_result.policy_name,
                risk_score=risk.score,
                reason=f"executor raised: {exc}",
                metadata=event.metadata,
                **base_kwargs,
            )
            return ToolExecutionResult(
                decision=decision_result.decision, event=failed_event, error=str(exc)
            )

        return ToolExecutionResult(decision=decision_result.decision, event=event, result=result)
