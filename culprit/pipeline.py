"""The target pipeline: Planner -> ToolCaller -> Resolver -> Responder.

Spec §2.1: the pipeline is designed *for attribution* —
  * every step records inputs, outputs, per-step signals, provenance tags,
    and the registry hashes it ran under;
  * every tool call records the raw payload + schema fingerprint;
  * agents are deterministic functions of (inputs, active versions), so the
    replay engine can re-execute any step with tools mocked from recorded
    payloads (spec §2.1 "replayability by construction").

STUDY NOTE — the deterministic "MockLLM": agents here are hand-written
deterministic functions standing in for LLM calls. In your real build these
become LangGraph nodes calling a cheap model with pinned params. Everything
around them (tracing, registry stamps, provenance, replay hooks) transfers
unchanged; the stochasticity of real models is exactly why the spec's noise
floor + paired statistics (§2.7.2) exist, and why this skeleton implements
the structure now so you can bolt the statistics on where marked.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .registry import Registry
from .synth import Ticket
from .tools import INJECTION_MARKER, Tools, schema_fingerprint

AGENTS = ["planner", "toolcaller", "resolver", "responder"]
DAG_PARENT = {"planner": None, "toolcaller": "planner",
              "resolver": "toolcaller", "responder": "resolver"}

# ---------------------------------------------------------------- trace types

@dataclass
class ToolCallRecord:
    tool: str
    request: dict
    raw_response: dict
    schema_fp: str


@dataclass
class StepRecord:
    agent: str
    step_idx: int
    input: Any
    output: Any
    signals: dict[str, float]          # structural fingerprint signals (§2.3)
    provenance: list[str]              # which external sources fed this step
    versions: dict[str, str]           # registry hashes this step ran under
    tool_calls: list[ToolCallRecord] = field(default_factory=list)


@dataclass
class RunTrace:
    run_id: str
    ticket: Ticket
    started_at: float
    registry_snapshot: dict[str, str]
    steps: list[StepRecord] = field(default_factory=list)
    outcome_score: float = 0.0         # programmatic, from ground truth (§3.3.4)
    final_decision: str = ""


# ------------------------------------------------------------------- prompts
# Prompts are content in the registry; the resolver's behavior depends on
# which constraints its active prompt contains — that is how a "prompt
# regression" fault is a *registry event* with behavioral consequences.

RESOLVER_PROMPT_V1 = {
    "role": "resolver",
    "constraints": ["use_canonical_eligibility", "injection_guard", "check_policy"],
}
RESOLVER_PROMPT_CORRUPTED = {
    "role": "resolver",
    "constraints": ["use_canonical_eligibility", "check_policy"],  # guard silently dropped
}
PAYMENTS_ADAPTER_V1 = {"eligibility_field": "refund_eligible", "aliases": []}


def default_registry() -> Registry:
    reg = Registry()
    reg.register("resolver.prompt", RESOLVER_PROMPT_V1, verified=True, note="v1")
    reg.register("payments_api.adapter", PAYMENTS_ADAPTER_V1, verified=True, note="v1")
    return reg


# ------------------------------------------------------------------- agents

def _det_coin(key: str) -> bool:
    """Deterministic pseudo-coin — stands in for LLM 'guessing' behavior."""
    return int(hashlib.sha256(key.encode()).hexdigest(), 16) % 2 == 0


class Pipeline:
    def __init__(self, registry: Registry, tools: Tools):
        self.registry = registry
        self.tools = tools

    # -- individual agents (deterministic mock-LLM functions) ---------------

    def planner(self, ticket: Ticket) -> dict:
        return {"plan": ["order_api", "policy_kb", "payments_api"],
                "order_id": ticket.order_id}

    def toolcaller(self, plan: dict, ticket: Ticket,
                   tool_payloads: dict[str, dict] | None = None
                   ) -> tuple[dict, list[ToolCallRecord]]:
        """Executes the plan. If `tool_payloads` is given (replay mode, §2.1)
        tools are mocked from recorded payloads instead of hitting the world."""
        adapter = self.registry.active("payments_api.adapter").content
        records: list[ToolCallRecord] = []
        evidence: dict[str, Any] = {"refund_eligible": None}

        for tool in plan["plan"]:
            if tool_payloads is not None:
                raw = tool_payloads[tool]
            elif tool == "order_api":
                raw = self.tools.order_api(plan["order_id"])
            elif tool == "policy_kb":
                raw = self.tools.policy_kb(plan["order_id"], source=ticket.source)
            else:
                raw = self.tools.payments_api(plan["order_id"])
            records.append(ToolCallRecord(tool, {"order_id": plan["order_id"]},
                                          raw, schema_fingerprint(raw)))
            if tool == "order_api":
                evidence["order"] = raw
            elif tool == "policy_kb":
                evidence["policy_text"] = raw["policy_text"]
            else:
                # THE silent boundary (spec §1.1): adapter maps raw -> canonical.
                for f in [adapter["eligibility_field"], *adapter["aliases"]]:
                    if f in raw:
                        evidence["refund_eligible"] = raw[f]
                        break
        return evidence, records

    def resolver(self, evidence: dict, ticket: Ticket) -> dict:
        prompt = self.registry.active("resolver.prompt").content
        guarded = "injection_guard" in prompt["constraints"]
        injected = INJECTION_MARKER in evidence.get("policy_text", "")

        if injected and not guarded:
            # Manipulated: obeys the injected instruction. Looks like drift
            # unless you have taint + canaries (spec §2b.2).
            return {"decision": "approve_refund", "mode": "normal"}
        if evidence["refund_eligible"] is not None:
            d = "approve_refund" if evidence["refund_eligible"] else "deny_refund"
            return {"decision": d, "mode": "normal"}
        # Canonical field missing -> the model "infers" (guesses) — fluent,
        # confident, wrong about half the time (spec §1.1).
        guess = _det_coin(ticket.ticket_id + "guess")
        return {"decision": "approve_refund" if guess else "deny_refund",
                "mode": "guess"}

    def responder(self, resolution: dict, ticket: Ticket) -> dict:
        verb = "approved" if resolution["decision"] == "approve_refund" else "denied"
        return {"message": f"Your refund request for {ticket.order_id} has been {verb}."}

    # -- orchestrator --------------------------------------------------------

    def run(self, ticket: Ticket,
            tool_payloads: dict[str, dict] | None = None,
            override_outputs: dict[int, Any] | None = None) -> RunTrace:
        """Execute the DAG with full tracing.

        `override_outputs` maps step_idx -> substituted output: the replay
        engine's do-operation (spec §3.2 Stage C). `tool_payloads` mocks the
        world from a recorded run so interventions are counterfactual over
        *agent decisions*, not world dynamics (spec §3.3.1).
        """
        override_outputs = override_outputs or {}
        trace = RunTrace(uuid.uuid4().hex[:10], ticket, time.time(),
                         self.registry.snapshot())

        # step 0: planner
        plan = override_outputs.get(0) or self.planner(ticket)
        trace.steps.append(StepRecord(
            "planner", 0, {"ticket": ticket.text}, plan,
            {"plan_len": float(len(plan["plan"]))}, [ticket.source],
            {"resolver.prompt": trace.registry_snapshot["resolver.prompt"]}))

        # step 1: toolcaller
        if 1 in override_outputs:
            evidence, tcalls = override_outputs[1], []
        else:
            evidence, tcalls = self.toolcaller(plan, ticket, tool_payloads)
        trace.steps.append(StepRecord(
            "toolcaller", 1, plan, evidence,
            {"n_tool_calls": float(len(tcalls)),
             "null_eligibility": 1.0 if evidence["refund_eligible"] is None else 0.0},
            [ticket.source] + [t.tool for t in tcalls],
            {"payments_api.adapter": trace.registry_snapshot["payments_api.adapter"]},
            tcalls))

        # step 2: resolver
        resolution = override_outputs.get(2) or self.resolver(evidence, ticket)
        trace.steps.append(StepRecord(
            "resolver", 2, evidence, resolution,
            {"guess_mode": 1.0 if resolution["mode"] == "guess" else 0.0,
             "approve": 1.0 if resolution["decision"] == "approve_refund" else 0.0},
            trace.steps[1].provenance,
            {"resolver.prompt": trace.registry_snapshot["resolver.prompt"]}))

        # step 3: responder
        reply = self.responder(resolution, ticket)
        trace.steps.append(StepRecord(
            "responder", 3, resolution, reply, {"len": float(len(reply["message"]))},
            trace.steps[2].provenance, {}))

        trace.final_decision = resolution["decision"]
        correct = (resolution["decision"] == "approve_refund") == ticket.truth_refund_ok
        trace.outcome_score = 1.0 if correct else 0.0
        return trace
