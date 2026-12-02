# Culprit — Phase 0 reference implementation

A working, end-to-end slice of the system described in `culprit_project_spec.md`: a multi-agent pipeline that is observed, attributed, remediated, verified, and audited — with the spec's §1.1 "Tuesday incident" (a payments API silently renaming its schema) played out through the full loop.

**What this is:** the months 1–3 skeleton from spec §5.1 P0, plus thin working slices of every later phase so the *whole control loop* closes: replay-based localization (P2), remediation with the safety invariant (P3), pre-registered SPRT verification (P3), injection attribution (P4), HMAC audit chain (P4). It exists to be reverse-engineered and then rebuilt by you, with real LLMs, differently and better.

**What this is not:** the project. Zero external dependencies, deterministic mock agents, one incident type demoed. Every simplification is listed below with what replaces it in your build.

## Run it

```
py demo.py            # the Tuesday incident, end to end (~1 second)
py -m pytest tests/   # 12 tests: each injects a labeled fault and checks the verdict
```

Everything is seeded; run the demo twice and diff — byte-identical.

## Module → spec map (suggested study order)

| Order | Module | Spec | The idea to extract |
|---|---|---|---|
| 1 | `synth.py` | §4.1 | Programmatic ground truth; seeded reproducibility |
| 2 | `registry.py` | §2.1 | Content-addressed versions; the `verified` flag that powers the invariant |
| 3 | `tools.py` | §2.7.3 | Faults injected at the tool boundary; schema fingerprinting as tier-1 evidence |
| 4 | `pipeline.py` | §2.1 | Tracing, provenance tags, and replay hooks (`tool_payloads`, `override_outputs`) designed in, not bolted on |
| 5 | `tracestore.py` | §2.2 | Schema designed backward from the queries the planes need |
| 6 | `detect.py` | §2.3 | Reference windows, z-scores, hand-rolled CUSUM with onset estimation |
| 7 | `replay.py` | §3.2C | **Study hardest.** do-operations via output substitution; failure-signature localization; the noise-floor slot where real-LLM statistics go |
| 8 | `attribution.py` | §3 | The evidence hierarchy enforced structurally; RCA graph screening; the auditable cause classifier; abstention |
| 9 | `remediate.py` | §2a | The invariant *in code*: novel states never auto-apply; unverified rollback targets are refused |
| 10 | `verify.py` | §2a, §2b.3 | Pre-registration enforced by timestamp; sealed canaries in the live (faulted) world; Wald's SPRT |
| 11 | `audit.py` | §2b.4 | HMAC chain over decisions *with evidence pointers* |
| 12 | `tests/` | §4 | Each test = one labeled fault + an asserted verdict: the seed of the Phase 1 harness |

## Three design decisions worth understanding before rebuilding

1. **Localization is by failure-signature persistence, not final-answer correctness** (`replay.py`). Substituting another run's step output changes what the correct final answer *would be*, so "is the answer right now?" is ill-posed under intervention; "did the failure signature clear?" is well-posed. This is spec §2.7.2 made concrete, and it took a real design choice — sit with why.
2. **Sealed canaries live in the live world** (`verify.py`). A canary set in a pristine parallel environment would verify a broken fix, because the fault lives in the world and the fix lives in the adapter. This bug existed in this repo for exactly one commit; the comment marks the grave. It is the false-success failure mode of §2b.3 in miniature.
3. **The classifier is a hand-built decision procedure** (`attribution.py`), evidence-hierarchy ordered, every branch citing its evidence. Resist upgrading it to a learned model until Phase 5, and then only as a *comparison* — auditability is a feature of the diagnostic layer, not a limitation.

## Honest simplifications (and what replaces them)

| Here | In your build |
|---|---|
| Deterministic mock agents | LangGraph nodes calling a cheap real model, pinned params; everything around them transfers |
| Noise floor = 0, one replay per intervention | N unmodified replays estimating outcome variance; paired bootstrap per intervention (spec §2.7.2) |
| One failure signature, hand-picked | Signatures derived from the anomaly evidence per incident |
| Injection scan = marker string match | Detector ensemble + the taint-correlation analysis of §2b.2 (canary-clean vs. tainted-live) |
| Static 4-node linear DAG | Arbitrary LangGraph DAGs; `DAG_PARENT` becomes a real graph walk |
| No embeddings, no judges | Added as evidence tiers 3–4, *below* the deterministic and interventional tiers, never above |
| No dashboard | Spec §6, after the engine earns one |
| In-memory registry, SQLite traces | Persistent registry with signed entries; Postgres + pgvector |

## The rebuild path

Don't port this code — re-derive it. Suggested loop per module: read it, close it, write your own from the spec section, then diff against this version and interrogate every difference (some of yours will be better; know which and why). When you swap the mock agents for real LLM calls, the first thing that breaks is Stage C — replay stops being deterministic — and fixing that properly *is* Phase 2 of the spec. That is the moment this stops being a reference and starts being your project.
