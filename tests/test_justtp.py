import unittest

from justtp import InMemoryTransport, JustTP, TransportEnvelope


class JustTPTests(unittest.TestCase):
    def test_ordinary_payload_moves_between_registered_endpoints(self) -> None:
        transport = InMemoryTransport()
        tp = JustTP(transport)
        tp.register_endpoint("worker-a")
        tp.register_endpoint("worker-b")

        envelope = TransportEnvelope(
            envelope_id="env-1",
            principal_id="principal-1",
            kind="job",
            source="worker-a",
            target="worker-b",
            payload={"task": "run"},
        )

        receipt = tp.send(envelope)

        self.assertEqual(receipt["status"], "delivered")
        self.assertEqual(transport.receive("worker-b")[0], envelope)

    def test_unknown_target_fails_closed(self) -> None:
        tp = JustTP(InMemoryTransport())
        tp.register_endpoint("worker-a")

        envelope = TransportEnvelope(
            envelope_id="env-2",
            principal_id="principal-1",
            kind="result",
            source="worker-a",
            target="missing",
            payload={"ok": True},
        )

        with self.assertRaisesRegex(RuntimeError, "unknown JustTP endpoint"):
            tp.send(envelope)

    def test_raw_credentials_are_rejected(self) -> None:
        tp = JustTP(InMemoryTransport())
        tp.register_endpoint("a")
        tp.register_endpoint("b")

        envelope = TransportEnvelope(
            envelope_id="env-3",
            principal_id="principal-1",
            kind="context",
            source="a",
            target="b",
            payload={"api_key": "secret"},
        )

        with self.assertRaisesRegex(ValueError, "raw credential material"):
            tp.send(envelope)

    def test_credential_references_are_allowed(self) -> None:
        transport = InMemoryTransport()
        tp = JustTP(transport)
        tp.register_endpoint("a")
        tp.register_endpoint("b")

        envelope = TransportEnvelope(
            envelope_id="env-4",
            principal_id="principal-1",
            kind="context",
            source="a",
            target="b",
            payload={"credential_ref": "provider://google/main"},
        )

        tp.send(envelope)

        self.assertEqual(transport.receive("b")[0].payload["credential_ref"], "provider://google/main")

    def test_consequence_payload_requires_cnp_binding(self) -> None:
        tp = JustTP(InMemoryTransport())
        tp.register_endpoint("a")
        tp.register_endpoint("b")

        envelope = TransportEnvelope(
            envelope_id="env-5",
            principal_id="principal-1",
            kind="effect",
            source="a",
            target="b",
            payload={"action": "send"},
            consequence=True,
        )

        with self.assertRaisesRegex(RuntimeError, "CNP binding"):
            tp.send(envelope)

    def test_consequence_payload_with_cnp_binding_can_move(self) -> None:
        transport = InMemoryTransport()
        tp = JustTP(transport)
        tp.register_endpoint("a")
        tp.register_endpoint("b")

        envelope = TransportEnvelope(
            envelope_id="env-6",
            principal_id="principal-1",
            kind="effect",
            source="a",
            target="b",
            payload={"action": "send"},
            consequence=True,
            cnp_binding="cnp://grant/grant-1",
        )

        receipt = tp.send(envelope)

        self.assertEqual(receipt["cnp_binding"], "cnp://grant/grant-1")
        self.assertEqual(transport.receive("b")[0], envelope)


if __name__ == "__main__":
    unittest.main()
