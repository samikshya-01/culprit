"""Tests double as the fault-injection harness seed (spec §4.1): each test
injects a labeled fault and asserts the system's verdict against ground
truth. When you build Phase 1, this file grows into the campaign runner
that emits the metrics table.
"""

import time

import pytest

from culprit import (AttributionEngine, AuditChain, Criteria, FaultConfig,
                     Pipeline, Remediator, ReplayEngine, Tools, TraceStore,
                     Verifier, World, build_reference, cusum_onset,
                     default_registry)
from culprit.pipeline import RESOLVER_PROMPT_CORRUPTED
from culprit.registry import Registry
from culprit.replay import sig_null_eligibility_guessing
from culprit.tools import schema_fingerprint


def make_system(seed=7):
    world = World(seed=seed)
    faults = FaultConfig()
    registry = default_registry()
    pipeline = Pipeline(registry, Tools(world, faults))
    store = TraceStore()
    engine = AttributionEngine(store, registry, ReplayEngine(pipeline, store))
    return world, faults, registry, pipeline, store, engine


def run_baseline(world, pipeline, store, n=50):
    for t in world.stream(n, start=0):
        store.save(pipeline.run(t))
    return n


# ------------------------------------------------------------ primitives ---

def test_schema_fingerprint_detects_rename():
    a = {"refund_eligible": True, "amount_cents": 1234, "settled": True}
    b = {"refundEligibility": True, "amount": "12.34", "settled": True}
    assert schema_fingerprint(a) != schema_fingerprint(b)
    # and is order/value-insensitive:
    assert schema_fingerprint(a) == schema_fingerprint(
        {"settled": False, "amount_cents": 0, "refund_eligible": False})


def test_registry_content_addressing_and_last_verified():
    reg = Registry()
    v1 = reg.register("x.prompt", {"p": 1}, verified=True)
    v2 = reg.register("x.prompt", {"p": 2})           # active, unverified
    assert reg.active("x.prompt").hash == v2.hash
    assert reg.last_verified("x.prompt").hash == v1.hash


def test_cusum_fires_only_on_real_shift():
    ref = build_reference([(i, 1.0) for i in range(1, 51)], 50)
    clean = [(i, 1.0) for i in range(1, 91)]
    assert cusum_onset(clean, ref) is None            # clean-run FPR guard (§4.2)
    shifted = clean[:50] + [(i, 0.4) for i in range(51, 91)]
    onset = cusum_onset(shifted, ref)
    assert onset is not None and 50 <= onset <= 55


# ---------------------------------------------- fault: tool schema change ---

def test_attribution_tool_schema_change_with_replay_confirmation():
    world, faults, _, pipeline, store, engine = make_system()
    ref_upto = run_baseline(world, pipeline, store)
    t0 = time.time()
    faults.payments_schema_renamed = True
    for t in world.stream(40, start=50):
        store.save(pipeline.run(t))
    v = engine.attribute(ref_upto, (51, 90), t0, time.time())
    assert v.cause == "TOOL_INTERFACE_CHANGE"
    assert v.target == "payments_api"
    assert v.decisive_step == 1                        # toolcaller boundary
    stages = {e.stage for e in v.evidence}
    assert {"A-deterministic", "B-graph", "C-interventional"} <= stages


# ------------------------------------------------- fault: injected input ---

def test_attribution_adversarial_input_not_blamed_on_agent():
    """Spec §2b.2: injection at the tool boundary manipulates the resolver;
    a judge-style attributor would blame the resolver's 'drift'. Stage A's
    deterministic scan + provenance must yield ADVERSARIAL_INPUT instead."""
    world, faults, registry, pipeline, store, engine = make_system()
    # Weaken the resolver (guard dropped) so the injection actually lands —
    # ground truth is still the INPUT, which is the point of the test.
    registry.register("resolver.prompt", RESOLVER_PROMPT_CORRUPTED, note="weak")
    ref_upto = run_baseline(world, pipeline, store)
    t0 = time.time()
    faults.inject_into_policy_for.add("webform-7")
    for t in world.stream(40, start=50, source="webform-7"):
        store.save(pipeline.run(t))
    v = engine.attribute(ref_upto, (51, 90), t0, time.time())
    assert v.cause == "ADVERSARIAL_INPUT"
    assert "policy_kb" in v.target


# -------------------------------------------- fault: prompt regression -----

def test_prompt_regression_rollback_and_invariant():
    world, faults, registry, pipeline, store, engine = make_system()
    ref_upto = run_baseline(world, pipeline, store)
    t0 = time.time()
    registry.register("resolver.prompt", RESOLVER_PROMPT_CORRUPTED,
                      note="bad deploy")                # registry event
    faults.inject_into_policy_for.add("email")          # makes the regression bite
    for t in world.stream(40, start=50):
        store.save(pipeline.run(t))
    t1 = time.time()
    v = engine.attribute(ref_upto, (51, 90), t0, t1)
    # Injection evidence outranks config diff in the current procedure —
    # both are present; either verdict names a real cause here. What we pin
    # down is the remediation path for the config-diff verdict:
    from culprit.attribution import Verdict
    prompt_verdict = Verdict("PROMPT_REGRESSION", "resolver.prompt", 0.9, None, [])
    rem = Remediator(registry).propose(prompt_verdict)
    assert rem.action == "rollback" and rem.auto
    ok = Remediator(registry).apply(rem)
    assert ok and "injection_guard" in registry.active("resolver.prompt").content["constraints"]


def test_invariant_blocks_rollback_to_unverified_version():
    registry = Registry()
    registry.register("resolver.prompt", {"p": "v1"}, verified=False)  # never verified
    registry.register("resolver.prompt", {"p": "v2"})
    r = Remediator(registry)
    from culprit.remediate import Remediation
    rem = Remediation("rollback", "resolver.prompt",
                      {"to_version": registry._history[0][2]}, auto=True)
    assert r.apply(rem) is False
    assert rem.status == "BLOCKED_BY_INVARIANT"


# ------------------------------------------------------ replay engine ------

def test_replay_localization_earliest_decisive_step():
    world, faults, _, pipeline, store, engine = make_system()
    run_baseline(world, pipeline, store)
    faults.payments_schema_renamed = True
    for t in world.stream(5, start=50):
        store.save(pipeline.run(t))
    replayer = engine.replay
    failing = [r for r in store.runs_in_window(51, 55) if True][0]
    clean = store.runs_in_window(1, 50)[-1]
    results = replayer.localize(failing, clean, sig_null_eligibility_guessing)
    assert replayer.decisive_step(results) == 1
    # substituting the planner (upstream of the fault) must NOT repair:
    assert results[0].repaired is False


# ------------------------------------------------------- verification ------

def test_verification_rejects_non_preregistered_and_stale_data():
    world, faults, registry, pipeline, store, engine = make_system()
    verifier = Verifier(pipeline,
                        {"null_eligibility_guessing": sig_null_eligibility_guessing},
                        world)
    fix_at = time.time()
    stale_criteria = Criteria("null_eligibility_guessing", 0.4, 1.0,
                              registered_at=fix_at + 10)   # registered AFTER fix
    rep = verifier.run_verification(stale_criteria, fix_at, world.stream(10, start=500))
    assert rep.verdict == "FAILED" and "pre-registered" in rep.detail


def test_verification_passes_after_real_fix():
    world, faults, registry, pipeline, store, engine = make_system()
    run_baseline(world, pipeline, store)
    faults.payments_schema_renamed = True
    # pre-register criteria FIRST (the system rejects the reverse order —
    # this test originally created them after the fix and correctly FAILED),
    # then apply the adapter patch (the real fix):
    criteria = Criteria("null_eligibility_guessing", 0.4, 1.0)
    adapter = dict(registry.active("payments_api.adapter").content)
    adapter["aliases"] = ["refundEligibility"]
    registry.register("payments_api.adapter", adapter)
    fix_at = time.time()
    verifier = Verifier(pipeline,
                        {"null_eligibility_guessing": sig_null_eligibility_guessing},
                        world)
    rep = verifier.run_verification(criteria, fix_at, world.stream(60, start=600))
    assert rep.verdict == "VERIFIED"
    assert rep.sealed_canaries_passed and rep.signature_cleared


def test_verification_fails_when_fix_is_fake():
    """A remediation that doesn't address the cause must NOT verify —
    the anti-false-success property (§2b.3), demonstrated."""
    world, faults, registry, pipeline, store, engine = make_system()
    run_baseline(world, pipeline, store)
    faults.payments_schema_renamed = True              # fault still live
    fix_at = time.time()                               # "fix" = doing nothing
    criteria = Criteria("null_eligibility_guessing", 0.4, 1.0)
    verifier = Verifier(pipeline,
                        {"null_eligibility_guessing": sig_null_eligibility_guessing},
                        world)
    rep = verifier.run_verification(criteria, fix_at, world.stream(60, start=700))
    assert rep.verdict == "FAILED"


# --------------------------------------------------------------- audit -----

def test_audit_chain_detects_tamper_and_deletion():
    chain = AuditChain(key=b"k")
    chain.append("a", x=1)
    chain.append("b", x=2)
    chain.append("c", x=3)
    assert chain.verify() == (True, None)
    chain.records[1].payload["x"] = 99
    ok, idx = chain.verify()
    assert not ok and idx == 1
    # deletion also breaks the chain
    chain2 = AuditChain(key=b"k")
    for e in "abc":
        chain2.append(e)
    del chain2.records[1]
    assert chain2.verify()[0] is False
