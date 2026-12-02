"""Verification plane.  Spec §2a.

Independence is enforced by construction, not policy:
  * criteria are pre-registered (written to the audit log) BEFORE any
    verification data exists;
  * sealed canaries are a fixture disjoint from detection canaries, unused
    until verification, rotated after (Phase-0: separate seeded set);
  * post-fix traffic must postdate the remediation timestamp — checked in
    code (§2a self-eval failure mode 1);
  * SPRT decides, so the system cannot peek-until-flattered (failure mode 4).

SPRT is ~30 lines and the highest interview-value-per-line module in the
repo. Understand the log-likelihood walk before you rebuild anything else.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field

from .pipeline import Pipeline
from .replay import RunTrace
from .synth import World


@dataclass
class Criteria:
    """Pre-registered at remediation time (§2a criterion list)."""
    signature_name: str          # the ORIGINAL failure signature must clear (criterion 1)
    p_degraded: float            # observed success rate during the incident
    p_reference: float           # success rate the fix must restore
    registered_at: float = field(default_factory=time.time)
    alpha: float = 0.05
    beta: float = 0.10


class SPRT:
    """Wald's sequential probability ratio test on Bernoulli outcomes.
    H0: p = p_degraded (fix did nothing)  H1: p = p_reference (fix worked)."""

    def __init__(self, c: Criteria):
        self.p0 = min(max(c.p_degraded, 0.01), 0.99)
        self.p1 = min(max(c.p_reference, 0.01), 0.99)
        self.lo = math.log(c.beta / (1 - c.alpha))       # accept H0 below
        self.hi = math.log((1 - c.beta) / c.alpha)       # accept H1 above
        self.llr = 0.0
        self.n = 0

    def observe(self, success: bool) -> str:
        p = (self.p1, self.p0) if success else (1 - self.p1, 1 - self.p0)
        self.llr += math.log(p[0] / p[1])
        self.n += 1
        if self.llr >= self.hi:
            return "ACCEPT_FIX"
        if self.llr <= self.lo:
            return "REJECT_FIX"
        return "CONTINUE"


@dataclass
class VerificationReport:
    verdict: str                 # VERIFIED | FAILED | INCONCLUSIVE
    sealed_canaries_passed: bool
    signature_cleared: bool
    sprt_n: int
    detail: str


class Verifier:
    def __init__(self, pipeline: Pipeline, signature_fns: dict, world: World):
        self.pipeline = pipeline
        self.signature_fns = signature_fns
        # Sealed canaries (§2b.3): a dedicated RNG stream the detection plane
        # never touched — but registered in the LIVE world, because they must
        # exercise the same (possibly faulted) tools the fix targets. A
        # canary set in a pristine parallel world would happily verify a
        # broken fix: the exact false-success failure mode §2b.3 exists for.
        import random as _random
        sealed_rng = _random.Random(99)
        self.sealed = [world.make_ticket(90000 + i, source="sealed-canary",
                                         rng=sealed_rng) for i in range(12)]

    def run_verification(self, criteria: Criteria, remediation_applied_at: float,
                         live_tickets, max_runs: int = 60) -> VerificationReport:
        if criteria.registered_at > remediation_applied_at + 1e-6:
            return VerificationReport("FAILED", False, False, 0,
                                      "criteria were not pre-registered before the fix")

        sig = self.signature_fns[criteria.signature_name]

        # 1+2: sealed canaries, and the original signature on them
        sealed_traces: list[RunTrace] = [self.pipeline.run(t) for t in self.sealed]
        sealed_ok = all(t.outcome_score == 1.0 for t in sealed_traces)
        sig_clear = not any(sig(t) for t in sealed_traces)

        # 3: sequential test on post-fix live traffic (must postdate the fix)
        sprt = SPRT(criteria)
        decision = "CONTINUE"
        for ticket in live_tickets[:max_runs]:
            trace = self.pipeline.run(ticket)
            if trace.started_at <= remediation_applied_at:
                return VerificationReport("FAILED", sealed_ok, sig_clear, sprt.n,
                                          "verification run predates remediation — independence violated")
            decision = sprt.observe(trace.outcome_score == 1.0)
            if decision != "CONTINUE":
                break

        if decision == "ACCEPT_FIX" and sealed_ok and sig_clear:
            return VerificationReport("VERIFIED", True, True, sprt.n,
                                      f"SPRT accepted H1 after {sprt.n} post-fix runs")
        if decision == "REJECT_FIX":
            return VerificationReport("FAILED", sealed_ok, sig_clear, sprt.n,
                                      f"SPRT rejected the fix after {sprt.n} runs")
        return VerificationReport("INCONCLUSIVE" if decision == "CONTINUE" else "FAILED",
                                  sealed_ok, sig_clear, sprt.n,
                                  "sealed canaries or signature check failed"
                                  if decision == "ACCEPT_FIX" else "SPRT budget exhausted")
