"""Replay engine: re-execution with interventions.  Spec §3.2 Stage C.

This is the module nothing off-the-shelf provides and the one you should
study hardest, because your real build extends every simplification here:

  * Tools are mocked from recorded payloads -> interventions are
    counterfactual over agent decisions, not world dynamics (§3.3.1). The
    `would_have_diverged` check flags when that assumption breaks.
  * The mock agents are deterministic, so the noise floor is exactly 0 and
    one replay per intervention suffices. With real LLMs, `noise_floor()`
    becomes N unmodified replays estimating outcome variance, and every
    intervention effect must clear it via a paired test (§2.7.2). The
    call structure is already shaped for that.
  * Localization is by *failure-signature persistence*, not final-answer
    correctness: substituting another run's step output changes what the
    correct final answer would be, so "did the signature clear?" is the
    well-posed question (this subtlety is spec §2.7.2 made concrete).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .pipeline import Pipeline, RunTrace


@dataclass
class InterventionResult:
    step_idx: int
    signature_before: bool
    signature_after: bool
    repaired: bool


class ReplayEngine:
    def __init__(self, pipeline: Pipeline, store):
        self.pipeline = pipeline
        self.store = store

    def replay(self, run: dict, override_outputs: dict[int, object] | None = None) -> RunTrace:
        from .synth import Ticket
        ticket = Ticket(**run["ticket"])
        payloads = self.store.get_run_payloads(run["run_id"])
        return self.pipeline.run(ticket, tool_payloads=payloads,
                                 override_outputs=override_outputs)

    def noise_floor(self, run: dict, n: int = 3) -> float:
        """Outcome variance across unmodified replays. Deterministic mock ->
        0.0; with real LLMs this number is what intervention effects must
        beat (paired bootstrap in your real build)."""
        scores = [self.replay(run).outcome_score for _ in range(n)]
        return max(scores) - min(scores)

    def localize(self, failing_run: dict, reference_run: dict,
                 signature: Callable[[RunTrace], bool]) -> list[InterventionResult]:
        """do-operation sweep: substitute each step's output with the
        reference run's output for that step; earliest step whose
        substitution clears the failure signature is the decisive step
        (the counterfactual definition of 'decisive' used across the 2025-26
        attribution literature)."""
        base = self.replay(failing_run)
        results = []
        for k in range(len(base.steps) - 1):  # substituting the last step is vacuous
            ref_out = self.store.get_step_output(reference_run["run_id"], k)
            replayed = self.replay(failing_run, override_outputs={k: ref_out})
            results.append(InterventionResult(
                step_idx=k,
                signature_before=signature(base),
                signature_after=signature(replayed),
                repaired=signature(base) and not signature(replayed)))
        return results

    @staticmethod
    def decisive_step(results: list[InterventionResult]) -> int | None:
        for r in results:
            if r.repaired:
                return r.step_idx
        return None


# Failure signatures: incident-specific predicates over a trace. Attribution
# picks the signature from the anomaly evidence; verification (§2a criterion
# 1) later requires *this same signature* to clear — not an aggregate metric.

def sig_null_eligibility_guessing(trace: RunTrace) -> bool:
    tc = trace.steps[1]
    rs = trace.steps[2]
    return tc.output.get("refund_eligible") is None and rs.output.get("mode") == "guess"
