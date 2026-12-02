"""Tamper-evident audit chain.  Spec §2b.4.

Each record's MAC covers (previous MAC || canonical payload), so rewriting
any historical decision — or reordering, or deleting — breaks every MAC
after it. Decisions are logged WITH their evidence pointers, so tampering
with a verdict's justification is as detectable as tampering with the
verdict.

Named open risk to carry into interviews: one HMAC key on one host is one
root compromise from useless; the real upgrade path is Merkle-batched roots
anchored in a second trust domain (§2b.4 open risk).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field


@dataclass
class AuditRecord:
    payload: dict
    prev_mac: str
    mac: str


@dataclass
class AuditChain:
    key: bytes
    records: list[AuditRecord] = field(default_factory=list)

    def _mac(self, prev: str, payload: dict) -> str:
        canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return hmac.new(self.key, (prev + canon).encode(), hashlib.sha256).hexdigest()

    def append(self, event: str, **fields) -> AuditRecord:
        payload = {"t": time.time(), "event": event, **fields}
        prev = self.records[-1].mac if self.records else "GENESIS"
        rec = AuditRecord(payload, prev, self._mac(prev, payload))
        self.records.append(rec)
        return rec

    def verify(self) -> tuple[bool, int | None]:
        """(chain_ok, index_of_first_bad_record)."""
        prev = "GENESIS"
        for i, rec in enumerate(self.records):
            if rec.prev_mac != prev or rec.mac != self._mac(prev, rec.payload):
                return False, i
            prev = rec.mac
        return True, None
