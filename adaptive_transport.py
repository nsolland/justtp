"""Opt-in, local send queue for replaceable JustTP state snapshots.

Inspired by Dreamscale Transport 0.1.1a173 (Apache-2.0): latest observation
wins and receiver send-phase hints. Independent implementation, no QUIC
internals or runtime dependency. The caller owns the event loop and must
only use this for complete, disposable snapshots, never deltas or effects.
"""
from __future__ import annotations

import time
from copy import deepcopy
from dataclasses import dataclass
from typing import Callable

from justtp import JustTP, TransportEnvelope


@dataclass(frozen=True)
class Pending:
    envelope: TransportEnvelope
    deadline: float
    ready_at: float


class SnapshotQueue:
    """Bounded single-owner queue; default JustTP.send remains unchanged.

    A receiver hint is advisory, supplied only by a trusted caller after
    authenticating the receiver. No hint can extend the local deadline.
    No automatic resend after an uncertain delivery. Clock is monotonic
    and deadlines are local, not wire timestamps.
    """

    def __init__(self, transport: JustTP, *, capacity: int = 128,
                 now: Callable[[], float] = time.monotonic):
        if type(capacity) is not int or not 1 <= capacity <= 4096:
            raise ValueError("invalid snapshot queue capacity")
        self._transport, self._capacity, self._now = transport, capacity, now
        self._pending: dict[tuple[str, str, str, str], Pending] = {}

    def submit(self, envelope: TransportEnvelope, *, channel: str,
               ttl_ms: float, receiver_delay_ms: float = 0) -> dict[str, object]:
        envelope.validate()
        if envelope.kind != "state" or envelope.consequence or envelope.cnp_binding is not None:
            raise ValueError("only disposable non-consequence state snapshots")
        if not isinstance(channel, str) or not channel.strip() or len(channel) > 256:
            raise ValueError("invalid snapshot channel")
        if type(ttl_ms) not in (int, float) or not 0 < ttl_ms <= 60000:
            raise ValueError("invalid local snapshot TTL")
        if (type(receiver_delay_ms) not in (int, float)
                or not 0 <= receiver_delay_ms <= 2000
                or receiver_delay_ms >= ttl_ms):
            receiver_delay_ms = 0
        key = (envelope.principal_id, envelope.source, envelope.target, channel)
        now = self._now()
        old = self._pending.get(key)
        if old is None and len(self._pending) >= self._capacity:
            raise OverflowError("snapshot queue full; drain before submitting")
        self._pending[key] = Pending(deepcopy(envelope), now + ttl_ms / 1000,
                                     now + receiver_delay_ms / 1000)
        return {"status": "queued", "envelope_id": envelope.envelope_id,
                "superseded": old.envelope.envelope_id if old else None}

    def drain_one(self) -> dict[str, object] | None:
        now = self._now()
        for key, item in self._pending.items():
            if item.deadline <= now:
                del self._pending[key]
                return {"status": "expired", "envelope_id": item.envelope.envelope_id}
        ready = [(key, item) for key, item in self._pending.items() if item.ready_at <= now]
        if not ready:
            return None
        key, item = min(ready, key=lambda pair: pair[1].deadline)
        del self._pending[key]
        if item.deadline <= self._now():
            return {"status": "expired", "envelope_id": item.envelope.envelope_id}
        try:
            return self._transport.send(item.envelope)
        except Exception:
            # A failed acknowledgement does not prove that delivery failed.
            return {"status": "delivery_uncertain", "envelope_id": item.envelope.envelope_id}
