"""Trace store.  Spec §2.2.

Own the schema, buy the transport: this is the "build yourself" column of
§2.8 because attribution needs fields generic stores don't model — raw tool
payloads (for replay + schema diffing), provenance tags (for taint analysis),
registry hashes (for change correlation).

SQLite here; Postgres+pgvector in your real build. The queries at the bottom
are what the detection and attribution planes actually consume — design your
schema from the queries backward, not the data forward.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict

from .pipeline import RunTrace

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY, seq INTEGER, ticket_id TEXT, source TEXT,
  started_at REAL, registry_snapshot TEXT, outcome_score REAL,
  final_decision TEXT, truth_refund_ok INTEGER, ticket_json TEXT
);
CREATE TABLE IF NOT EXISTS steps (
  run_id TEXT, step_idx INTEGER, agent TEXT, input TEXT, output TEXT,
  signals TEXT, provenance TEXT, versions TEXT,
  PRIMARY KEY (run_id, step_idx)
);
CREATE TABLE IF NOT EXISTS tool_payloads (
  run_id TEXT, step_idx INTEGER, tool TEXT, request TEXT,
  raw_response TEXT, schema_fp TEXT
);
"""


class TraceStore:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)
        self._seq = 0

    def save(self, t: RunTrace) -> int:
        self._seq += 1
        tk = t.ticket
        self.db.execute(
            "INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?,?)",
            (t.run_id, self._seq, tk.ticket_id, tk.source, t.started_at,
             json.dumps(t.registry_snapshot), t.outcome_score, t.final_decision,
             int(tk.truth_refund_ok), json.dumps(asdict(tk))))
        for s in t.steps:
            self.db.execute(
                "INSERT INTO steps VALUES (?,?,?,?,?,?,?,?)",
                (t.run_id, s.step_idx, s.agent, json.dumps(s.input, default=str),
                 json.dumps(s.output), json.dumps(s.signals),
                 json.dumps(s.provenance), json.dumps(s.versions)))
            for c in s.tool_calls:
                self.db.execute(
                    "INSERT INTO tool_payloads VALUES (?,?,?,?,?,?)",
                    (t.run_id, s.step_idx, c.tool, json.dumps(c.request),
                     json.dumps(c.raw_response), c.schema_fp))
        self.db.commit()
        return self._seq

    # ------------------------------------------------ queries the planes use

    def outcome_series(self) -> list[tuple[int, float]]:
        return self.db.execute(
            "SELECT seq, outcome_score FROM runs ORDER BY seq").fetchall()

    def signal_series(self, agent: str, signal: str) -> list[tuple[int, float]]:
        rows = self.db.execute(
            "SELECT r.seq, s.signals FROM steps s JOIN runs r USING(run_id) "
            "WHERE s.agent=? ORDER BY r.seq", (agent,)).fetchall()
        return [(seq, json.loads(sig).get(signal, 0.0)) for seq, sig in rows]

    def tool_fp_series(self, tool: str) -> list[tuple[int, str]]:
        return self.db.execute(
            "SELECT r.seq, p.schema_fp FROM tool_payloads p JOIN runs r USING(run_id) "
            "WHERE p.tool=? ORDER BY r.seq", (tool,)).fetchall()

    def runs_in_window(self, seq0: int, seq1: int) -> list[dict]:
        rows = self.db.execute(
            "SELECT run_id, seq, source, outcome_score, ticket_json FROM runs "
            "WHERE seq BETWEEN ? AND ? ORDER BY seq", (seq0, seq1)).fetchall()
        return [{"run_id": r, "seq": q, "source": src, "outcome_score": sc,
                 "ticket": json.loads(tj)} for r, q, src, sc, tj in rows]

    def get_run_payloads(self, run_id: str) -> dict[str, dict]:
        rows = self.db.execute(
            "SELECT tool, raw_response FROM tool_payloads WHERE run_id=?",
            (run_id,)).fetchall()
        return {tool: json.loads(raw) for tool, raw in rows}

    def get_step_output(self, run_id: str, step_idx: int):
        row = self.db.execute(
            "SELECT output FROM steps WHERE run_id=? AND step_idx=?",
            (run_id, step_idx)).fetchone()
        return json.loads(row[0]) if row else None

    def payload_has_marker(self, run_id: str, marker: str) -> list[str]:
        """Tools whose raw payloads in this run contain `marker` — the
        injection-scan primitive (spec §2b.2c)."""
        rows = self.db.execute(
            "SELECT tool, raw_response FROM tool_payloads WHERE run_id=?",
            (run_id,)).fetchall()
        return [tool for tool, raw in rows if marker in raw]
