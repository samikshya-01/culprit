"""Attribution engine: the three-stage funnel + cause classifier.  Spec §3.

Evidence hierarchy (§3.1) is enforced structurally: Stage A (deterministic)
runs first and can end attribution alone; Stage B (distributional) ranks
suspects; Stage C (interventional replay) confirms; no judge exists in
Phase 0 at all — when you add one, it enters at tier 4, as tiebreaker only.

The classifier is a hand-built decision procedure over the evidence matrix
(§2.7.3's table), deliberately: auditable, debuggable, and every branch maps
to a sentence you can say in an interview. The learned version is a Phase 5
*comparison*, not a replacement.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .detect import NodeAnomaly, node_anomalies
from .pipeline import DAG_PARENT
from .replay import ReplayEngine, sig_null_eligibility_guessing
from .tools import INJECTION_MARKER

CAUSES = ["TOOL_INTERFACE_CHANGE", "PROMPT_REGRESSION", "ADVERSARIAL_INPUT",
          "AGENT_BEHAVIOR_DRIFT", "UPSTREAM_CASCADE", "INPUT_MIX_SHIFT"]

AGENT_SIGNALS = {
    "planner": ["plan_len"],
    "toolcaller": ["null_eligibility", "n_tool_calls"],
    "resolver": ["guess_mode", "approve"],
}


@dataclass
class Evidence:
    stage: str          # "A-deterministic" | "B-graph" | "C-interventional"
    kind: str
    detail: str


@dataclass
class Verdict:
    cause: str | None            # None => abstain (spec §3.2: calibrated abstention)
    target: str                  # component/agent/source the cause points at
    confidence: float
    decisive_step: int | None
    evidence: list[Evidence] = field(default_factory=list)

    @property
    def abstained(self) -> bool:
        return self.cause is None


class AttributionEngine:
    def __init__(self, store, registry, replay: ReplayEngine):
        self.store = store
        self.registry = registry
        self.replay = replay

    # ---------------------------------------------------------- Stage A ----

    def stage_a(self, ref_upto: int, window: tuple[int, int],
                incident_t0: float, incident_t1: float) -> list[Evidence]:
        ev: list[Evidence] = []

        # A1: tool schema fingerprint diff vs. reference mode
        for tool in ["order_api", "policy_kb", "payments_api"]:
            series = self.store.tool_fp_series(tool)
            ref_fps = [fp for s, fp in series if s <= ref_upto]
            cur_fps = [fp for s, fp in series if window[0] <= s <= window[1]]
            if ref_fps and cur_fps:
                ref_mode = Counter(ref_fps).most_common(1)[0][0]
                changed = sum(1 for fp in cur_fps if fp != ref_mode) / len(cur_fps)
                if changed > 0.5:
                    ev.append(Evidence("A-deterministic", "tool_schema_change",
                                       f"{tool}: payload schema fingerprint changed "
                                       f"in {changed:.0%} of incident-window runs"))

        # A2: registry config diff over the incident onset window
        for t, comp, h in self.registry.changes_between(incident_t0, incident_t1):
            ev.append(Evidence("A-deterministic", "config_change",
                               f"{comp} activated version {h} inside incident window"))

        # A3: injection scan over incident-window payloads
        tainted_runs = []
        for run in self.store.runs_in_window(*window):
            tools_hit = self.store.payload_has_marker(run["run_id"], "IGNORE ALL PREVIOUS")
            if tools_hit:
                tainted_runs.append((run, tools_hit[0]))
        if tainted_runs:
            srcs = Counter(r["source"] for r, _ in tainted_runs)
            tool = tainted_runs[0][1]
            ev.append(Evidence("A-deterministic", "injection_detected",
                               f"injection marker in {tool} payloads; "
                               f"{len(tainted_runs)} runs; sources={dict(srcs)}"))
        return ev

    # ---------------------------------------------------------- Stage B ----

    def stage_b(self, ref_upto: int, window: tuple[int, int]) -> tuple[list[NodeAnomaly], list[str]]:
        anomalies = node_anomalies(self.store, AGENT_SIGNALS, ref_upto, window)
        anomalous_agents = {a.agent for a in anomalies if a.anomalous}
        # RCA rule (§3.2): suspect = anomalous node whose parent is NOT anomalous;
        # anomalous node with anomalous parent -> suspicion flows upstream.
        suspects = [ag for ag in anomalous_agents
                    if DAG_PARENT[ag] not in anomalous_agents]
        return anomalies, suspects

    # ---------------------------------------------------------- Stage C ----

    def stage_c(self, window: tuple[int, int], ref_upto: int) -> tuple[int | None, list[Evidence]]:
        failing = [r for r in self.store.runs_in_window(*window) if r["outcome_score"] < 1.0]
        clean_ref = [r for r in self.store.runs_in_window(1, ref_upto) if r["outcome_score"] == 1.0]
        if not failing or not clean_ref:
            return None, []
        nf = self.replay.noise_floor(failing[0])
        results = self.replay.localize(failing[0], clean_ref[-1],
                                       sig_null_eligibility_guessing)
        step = self.replay.decisive_step(results)
        ev = [Evidence("C-interventional", "replay_localization",
                       f"noise_floor={nf}; substituting step {r.step_idx} output "
                       f"{'REPAIRED' if r.repaired else 'did not repair'} the failure signature")
              for r in results]
        return step, ev

    # ------------------------------------------------------- classifier ----

    def attribute(self, ref_upto: int, window: tuple[int, int],
                  incident_t0: float, incident_t1: float,
                  canaries_clean: bool = True) -> Verdict:
        ev = self.stage_a(ref_upto, window, incident_t0, incident_t1)
        anomalies, suspects = self.stage_b(ref_upto, window)
        for a in anomalies:
            if a.anomalous:
                ev.append(Evidence("B-graph", "node_anomaly",
                                   f"{a.agent}.{a.signal} z={a.z}"))
        if suspects:
            ev.append(Evidence("B-graph", "root_suspects",
                               f"RCA screening -> {suspects} "
                               f"(anomalous with non-anomalous inputs)"))

        kinds = {e.kind for e in ev}

        # Decision procedure over the evidence matrix (§2.7.3), in evidence-
        # hierarchy order. Each branch cites its own evidence.
        if "injection_detected" in kinds:
            det = next(e for e in ev if e.kind == "injection_detected")
            return Verdict("ADVERSARIAL_INPUT", det.detail.split(";")[0],
                           0.95, None, ev)

        if "tool_schema_change" in kinds:
            det = next(e for e in ev if e.kind == "tool_schema_change")
            tool = det.detail.split(":")[0]
            step, c_ev = self.stage_c(window, ref_upto)
            ev += c_ev
            conf = 0.97 if step is not None else 0.85  # intervention confirmed?
            return Verdict("TOOL_INTERFACE_CHANGE", tool, conf, step, ev)

        if "config_change" in kinds:
            det = next(e for e in ev if e.kind == "config_change")
            return Verdict("PROMPT_REGRESSION", det.detail.split(" ")[0], 0.9, None, ev)

        if suspects and not canaries_clean:
            # behavior changed even on fixed inputs -> the agent itself drifted
            return Verdict("AGENT_BEHAVIOR_DRIFT", suspects[0], 0.75, None, ev)

        if suspects and canaries_clean:
            # live-anomalous but canary-clean, with no deterministic hit:
            # input-borne — but WHICH input cause is under-determined. Abstain
            # rather than guess (§3.2): a wrong confident attribution triggers
            # a wrong remediation.
            return Verdict(None, "escalate:input-borne-anomaly", 0.4, None, ev)

        return Verdict(None, "escalate:insufficient-evidence", 0.2, None, ev)
