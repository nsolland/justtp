import unittest
from justtp import JustTP, InMemoryTransport, TransportEnvelope


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.t = 0
        self.carrier = InMemoryTransport()
        self.tp = JustTP(self.carrier)
        for endpoint in ("a", "b"):
            self.tp.register_endpoint(endpoint)
        self.q = self.tp.snapshot_queue(capacity=2, now=lambda: self.t)

    def env(self, eid, principal="p", **kw):
        return TransportEnvelope(eid, principal, kw.pop("kind", "state"),
                                 "a", "b", **kw)

    def submit(self, eid, **kw):
        return self.q.submit(self.env(eid), channel="sensor", ttl_ms=100, **kw)

    def test_latest_only_and_actual_delivery(self):
        self.submit("1")
        self.assertEqual(self.submit("2")["superseded"], "1")
        self.assertEqual(self.q.drain_one()["status"], "delivered")
        self.assertEqual([e.envelope_id for e in self.carrier.receive("b")], ["2"])
        self.assertIsNone(self.q.drain_one())

    def test_principal_isolation_and_capacity(self):
        self.submit("1")
        self.q.submit(self.env("2", "other"), channel="sensor", ttl_ms=100)
        with self.assertRaises(OverflowError):
            self.q.submit(self.env("3"), channel="other", ttl_ms=100)
        self.q.drain_one()
        self.q.drain_one()
        self.assertEqual(len(self.carrier.receive("b")), 2)

    def test_hint_and_expiry(self):
        self.submit("1", receiver_delay_ms=50)
        self.assertIsNone(self.q.drain_one())
        self.t = .05
        self.assertEqual(self.q.drain_one()["status"], "delivered")
        self.submit("2")
        self.t = .2
        self.assertEqual(self.q.drain_one()["status"], "expired")
        self.assertEqual(len(self.carrier.receive("b")), 1)

    def test_bad_hint_ignored(self):
        for hint in (float("nan"), float("inf"), 10**1000, -1, 100, 2001, True, "50"):
            self.submit("1", receiver_delay_ms=hint)
            self.assertEqual(self.q.drain_one()["status"], "delivered")

    def test_protected_and_non_snapshot_rejected(self):
        for kind in ("job", "receipt", "checkpoint", "effect", "capability", "artifact"):
            with self.assertRaises(ValueError):
                self.q.submit(self.env("1", kind=kind), channel="c", ttl_ms=10)
        with self.assertRaises(ValueError):
            self.q.submit(self.env("2", consequence=True, cnp_binding="cnp://grant"),
                          channel="c", ttl_ms=10)
        with self.assertRaises(ValueError):
            self.q.submit(self.env("3", payload={"api_key": "x"}), channel="c", ttl_ms=10)
        self.assertIsNone(self.q.drain_one())

    def test_payload_is_copied(self):
        e = self.env("1", payload={"nested": {"value": 1}})
        self.q.submit(e, channel="c", ttl_ms=10)
        e.payload["nested"]["value"] = 2
        self.q.drain_one()
        self.assertEqual(self.carrier.receive("b")[0].payload["nested"]["value"], 1)

    def test_no_retry_on_uncertain_delivery(self):
        self.submit("1")
        def fail(e):
            raise RuntimeError("lost ack")
        self.carrier.deliver = fail
        self.assertEqual(self.q.drain_one()["status"], "delivery_uncertain")
        self.assertIsNone(self.q.drain_one())

    def test_standard_job_path_unmodified(self):
        self.assertEqual(self.tp.send(self.env("job", kind="job"))["status"], "delivered")
        self.assertEqual(self.carrier.receive("b")[0].envelope_id, "job")


if __name__ == "__main__":
    unittest.main()
