"""End-to-end demo: the Tuesday incident (spec §1.1) through the full loop.

    baseline -> silent tool schema change -> quality slides -> changepoint
    -> attribution funnel (A: schema diff, B: graph screening,
       C: replay confirmation) -> adapter patch proposed -> human approves
    -> pre-registered verification (sealed canaries + SPRT) -> VERIFIED
    -> audit chain check (+ a staged tamper being caught)

Run:  python3 demo.py
Everything is deterministic; run it twice and diff the output.
"""

from __future__ import annotations

import time

from culprit import (AttributionEngine, AuditChain, Criteria, FaultConfig,
                     Pipeline, Remediator, ReplayEngine, Tools, TraceStore,
                     Verifier, World, build_reference, cusum_onset,
                     default_registry)
from culprit.replay import sig_null_eligibility_guessing


def hr(title: str) -> None:
    print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")


def main() -> None:
    world = World(seed=7)
    faults = FaultConfig()
    registry = default_registry()
    pipeline = Pipeline(registry, Tools(world, faults))
    store = TraceStore()
    audit = AuditChain(key=b"demo-key-rotate-me")
    replayer = ReplayEngine(pipeline, store)
    engine = AttributionEngine(store, registry, replayer)
    remediator = Remediator(registry)
    verifier = Verifier(pipeline,
                        {"null_eligibility_guessing": sig_null_eligibility_guessing},
                        world)

    # ---- baseline: 50 clean runs -------------------------------------------
    hr("PHASE 1 — baseline traffic (50 runs, no faults)")
    for t in world.stream(50, start=0):
        store.save(pipeline.run(t))
    ref_upto = 50
    outs = store.outcome_series()
    ref = build_reference(outs, ref_upto)
    print(f"reference outcome score: mean={ref.mean:.3f} std={ref.std:.3f} over n={ref.n}")

    # ---- the Tuesday incident ----------------------------------------------
    hr("PHASE 2 — fault injection: payments API silently renames its schema")
    incident_t0 = time.time()
    faults.payments_schema_renamed = True
    print("harness ground truth: TOOL_INTERFACE_CHANGE @ payments_api, onset seq=51")
    for t in world.stream(40, start=50):
        store.save(pipeline.run(t))
    incident_t1 = time.time()

    # ---- detection ---------------------------------------------------------
    hr("PHASE 3 — detection (CUSUM changepoint on outcome score)")
    onset = cusum_onset(store.outcome_series(), ref)
    window = (onset, 90)
    degraded = [v for s, v in store.outcome_series() if s > onset]
    p_degraded = sum(degraded) / len(degraded)
    print(f"changepoint fired; estimated onset seq={onset}")
    print(f"post-onset success rate: {p_degraded:.2f}  (reference: {ref.mean:.2f})")
    audit.append("incident_opened", onset_seq=onset, p_degraded=p_degraded)

    # ---- attribution -------------------------------------------------------
    hr("PHASE 4 — attribution funnel")
    verdict = engine.attribute(ref_upto, window, incident_t0, incident_t1)
    for e in verdict.evidence:
        print(f"  [{e.stage:16s}] {e.kind}: {e.detail}")
    print(f"\nVERDICT: cause={verdict.cause}  target={verdict.target}  "
          f"confidence={verdict.confidence}  decisive_step={verdict.decisive_step}")
    audit.append("attribution_verdict", cause=verdict.cause, target=verdict.target,
                 confidence=verdict.confidence,
                 evidence=[f"{e.stage}:{e.kind}" for e in verdict.evidence])

    # ---- remediation (novel state -> human gate) ---------------------------
    hr("PHASE 5 — remediation")
    rem = remediator.propose(verdict)
    print(f"proposed: {rem.action} on {rem.target}  detail={rem.detail}  status={rem.status}")
    audit.append("remediation_proposed", action=rem.action, target=rem.target,
                 detail=rem.detail, status=rem.status)

    # Pre-register verification criteria BEFORE applying (spec §2a).
    criteria = Criteria(signature_name="null_eligibility_guessing",
                        p_degraded=p_degraded, p_reference=ref.mean)
    audit.append("verification_criteria_preregistered",
                 signature=criteria.signature_name,
                 p_degraded=criteria.p_degraded, p_reference=criteria.p_reference)

    print("human approves the adapter patch (invariant: novel states never auto-apply)")
    applied = remediator.apply(rem, approved_by="sam")
    applied_at = time.time()
    print(f"applied={applied}  status={rem.status}  "
          f"new adapter={registry.active('payments_api.adapter').content}")
    audit.append("remediation_applied", approved_by="sam", at=applied_at)

    # ---- verification ------------------------------------------------------
    hr("PHASE 6 — verification (sealed canaries + SPRT on post-fix traffic)")
    post_fix = world.stream(60, start=1000)
    report = verifier.run_verification(criteria, applied_at, post_fix)
    print(f"sealed canaries passed: {report.sealed_canaries_passed}")
    print(f"original failure signature cleared: {report.signature_cleared}")
    print(f"SPRT: {report.detail}")
    print(f"VERIFICATION VERDICT: {report.verdict}")
    if report.verdict == "VERIFIED":
        h = registry.active("payments_api.adapter").hash
        registry.mark_verified(h)
        print(f"adapter version {h} marked VERIFIED -> eligible as a future rollback target")
    audit.append("verification_outcome", verdict=report.verdict, sprt_n=report.sprt_n)

    # ---- audit integrity ---------------------------------------------------
    hr("PHASE 7 — audit chain")
    ok, _ = audit.verify()
    print(f"chain intact: {ok}  ({len(audit.records)} records)")
    print("staging a tamper: silently rewriting the attribution verdict...")
    audit.records[2].payload["cause"] = "AGENT_BEHAVIOR_DRIFT"  # frame the resolver
    ok, idx = audit.verify()
    print(f"chain intact after tamper: {ok}  -> first bad record index: {idx}")
    print("\nDone. Deterministic end-to-end; run again and diff.")


if __name__ == "__main__":
    main()
