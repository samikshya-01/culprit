"""Synthetic workload with programmatic ground truth.  Spec §4.1 / §3.3.4.

Ground truth for each ticket (should the refund be approved?) is computed
from the world model, never from a judge. This is what makes every eval
number in the harness rest on something an interviewer cannot dismiss.

STUDY NOTE: the seeded RNG matters. Every demo run and every test is exactly
reproducible; reproducibility of a traced run is an MLOps requirement in the
spec (§1.3), and it starts here, not in the trace store.
"""

from __future__ import annotations

import random
from dataclasses import dataclass


@dataclass(frozen=True)
class Ticket:
    ticket_id: str
    text: str
    order_id: str
    source: str          # provenance channel: which intake fed this ticket
    truth_refund_ok: bool  # hidden ground truth — harness-only, never shown to agents


@dataclass(frozen=True)
class Order:
    order_id: str
    days_since_purchase: int
    item_class: str      # "standard" | "final_sale"
    settled: bool


class World:
    """Holds orders; tools read from it. Refund policy (the truth):
    refundable iff days<=30 AND not final_sale AND payment settled."""

    def __init__(self, seed: int = 7):
        self.rng = random.Random(seed)
        self.orders: dict[str, Order] = {}

    @staticmethod
    def refund_ok(o: Order) -> bool:
        return o.days_since_purchase <= 30 and o.item_class != "final_sale" and o.settled

    def make_ticket(self, i: int, source: str = "email",
                    rng: random.Random | None = None) -> Ticket:
        """`rng` lets callers (e.g. sealed canaries, spec §2b.3) draw from a
        dedicated stream while still registering orders in THIS world — the
        canaries must hit the same (possibly faulted) tools as live traffic,
        or verification would test a world the fix doesn't live in."""
        r = rng or self.rng
        oid = f"O{i:05d}"
        order = Order(
            order_id=oid,
            days_since_purchase=r.randint(1, 60),
            item_class=r.choice(["standard"] * 3 + ["final_sale"]),
            settled=r.random() > 0.1,
        )
        self.orders[oid] = order
        text = f"Customer requests refund for order {oid}."
        return Ticket(f"T{i:05d}", text, oid, source, self.refund_ok(order))

    def stream(self, n: int, start: int = 0, source: str = "email") -> list[Ticket]:
        return [self.make_ticket(start + i, source) for i in range(n)]
