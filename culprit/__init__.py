"""Culprit — Phase 0 reference implementation.

Trustworthy failure attribution and verified remediation for multi-agent
LLM pipelines. See README.md for what this is (and is not), and the project
spec for the system it is a slice of.
"""

from .attribution import AttributionEngine, Verdict
from .audit import AuditChain
from .detect import build_reference, cusum_onset
from .pipeline import Pipeline, default_registry
from .registry import Registry
from .remediate import Remediator
from .replay import ReplayEngine
from .synth import World
from .tools import FaultConfig, Tools
from .tracestore import TraceStore
from .verify import Criteria, Verifier

__all__ = ["AttributionEngine", "Verdict", "AuditChain", "build_reference",
           "cusum_onset", "Pipeline", "default_registry", "Registry",
           "Remediator", "ReplayEngine", "World", "FaultConfig", "Tools",
           "TraceStore", "Criteria", "Verifier"]
