"""Remediation plane.  Spec §2a.

THE invariant, enforced in code, not convention:
    unattended remediation may only move the system to a previously-verified
    state. Anything novel (generated adapter patches, new prompts, source
    blocks) is proposed with status PENDING_APPROVAL and does nothing until
    a human approves.

This is simultaneously the bug-blast-radius bound and the poisoning-blast-
radius bound (§2b.1c): even a perfectly executed attack on the trigger can
only revert you to last week's known-good state.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .attribution import Verdict
from .registry import Registry


@dataclass
class Remediation:
    action: str                  # "rollback" | "adapter_patch" | "quarantine_source" | "escalate"
    target: str
    detail: dict = field(default_factory=dict)
    status: str = "PROPOSED"     # PROPOSED -> (AUTO_APPLIED | PENDING_APPROVAL) -> APPLIED
    auto: bool = False


class Remediator:
    def __init__(self, registry: Registry):
        self.registry = registry
        self.quarantined_sources: set[str] = set()

    def propose(self, verdict: Verdict) -> Remediation:
        if verdict.abstained:
            return Remediation("escalate", verdict.target,
                               {"reason": "attribution abstained"}, "ESCALATED")

        if verdict.cause == "PROMPT_REGRESSION":
            comp = verdict.target
            last_good = self.registry.last_verified(comp)
            if last_good and last_good.hash != self.registry.active(comp).hash:
                return Remediation("rollback", comp,
                                   {"to_version": last_good.hash}, auto=True)
            return Remediation("escalate", comp,
                               {"reason": "no previously-verified version to roll back to"},
                               "ESCALATED")

        if verdict.cause == "TOOL_INTERFACE_CHANGE":
            # Auto-DERIVE a candidate patch (fuzzy field match), never auto-APPLY:
            # a new adapter mapping is a novel state -> human gate (§2a table).
            patch = self._derive_adapter_patch(verdict)
            return Remediation("adapter_patch", f"{verdict.target}.adapter",
                               {"proposed_aliases": patch}, "PENDING_APPROVAL")

        if verdict.cause == "ADVERSARIAL_INPUT":
            return Remediation("quarantine_source", verdict.target,
                               {"note": "tainted channel quarantined pending review"},
                               "PENDING_APPROVAL")

        if verdict.cause == "AGENT_BEHAVIOR_DRIFT":
            comp = f"{verdict.target}.prompt"
            last_good = self.registry.last_verified(comp)
            if last_good:
                return Remediation("rollback", comp,
                                   {"to_version": last_good.hash}, auto=True)
            return Remediation("escalate", comp, {}, "ESCALATED")

        return Remediation("escalate", verdict.target or "?", {}, "ESCALATED")

    def _derive_adapter_patch(self, verdict: Verdict) -> list[str]:
        """Suggest aliases by fuzzy-matching the expected canonical field
        against keys seen in recent raw payloads. Deterministic derivation,
        auditable suggestion."""
        adapter = self.registry.active("payments_api.adapter").content
        want = adapter["eligibility_field"].replace("_", "").lower()
        # In a real build you'd pull recent payload keys from the store; the
        # engine passes the changed tool, and we scan a sample payload lazily
        # via the evidence text. Phase-0 simplification: known candidate set.
        candidates = ["refundEligibility", "refund_status", "eligibility"]
        return [c for c in candidates if want in c.replace("_", "").lower()
                or c.replace("_", "").lower() in want or "elig" in c.lower()][:1]

    def apply(self, rem: Remediation, *, approved_by: str | None = None) -> bool:
        """Enforces the invariant. Returns True iff the system state changed."""
        if rem.action == "rollback":
            to = self.registry.get(rem.detail["to_version"])
            if not to.verified:
                # Structural enforcement, not politeness: refuse.
                rem.status = "BLOCKED_BY_INVARIANT"
                return False
            self.registry.activate(rem.target, to.hash)
            rem.status = "AUTO_APPLIED"
            return True

        if rem.status == "PENDING_APPROVAL" and approved_by is None:
            return False  # sits pending; nothing changes unattended

        if rem.action == "adapter_patch":
            adapter = dict(self.registry.active(rem.target).content)
            adapter["aliases"] = list(dict.fromkeys(adapter["aliases"] + rem.detail["proposed_aliases"]))
            # New version enters UNVERIFIED — verification decides its flag.
            self.registry.register("payments_api.adapter", adapter,
                                   verified=False, note=f"patch approved by {approved_by}")
            rem.status = "APPLIED"
            return True

        if rem.action == "quarantine_source":
            self.quarantined_sources.add(rem.target.split("=")[-1])
            rem.status = "APPLIED"
            return True

        return False
